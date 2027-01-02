//! Best-effort enterprise audit event reporter for `VaultState`.
//!
//! Disabled by default. When configured with an [`AuditServerConfig`],
//! events are Ed25519-signed with the device key, persisted to a local
//! bounded FIFO queue, and flushed periodically and on lock/sync.
//!
//! Outages or server errors never block or lock out vault operations.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use baluard_core::audit_client::{
    AuditEventDraft, AuditEventQueue, AuditServerConfig, FlushOutcome, SigningKey,
    format_rfc3339_utc_micros, sign_audit_event, validate_endpoint_url,
};
use baluard_core::providers::types::provider_http_client;
use serde::Serialize;
use tokio::sync::{Mutex as AsyncMutex, watch};
use uuid::Uuid;

/// Serializable status snapshot returned by `audit.config.get` / `audit.config.set`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditReporterStatus {
    pub enabled: bool,
    pub configured: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config: Option<AuditServerConfig>,
    pub queued_events: usize,
}

/// Per-vault background audit reporter (cheap clone via internal `Arc`).
#[derive(Clone, Debug)]
pub struct AuditReporter {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    queue: AuditEventQueue,
    config_path: Option<PathBuf>,
    config: RwLock<Option<AuditServerConfig>>,
    http: reqwest::Client,
    flush_lock: AsyncMutex<()>,
    shutdown_tx: AsyncMutex<Option<watch::Sender<bool>>>,
}

impl AuditReporter {
    pub fn new(queue_path: PathBuf) -> Self {
        Self::with_paths(queue_path, None)
    }

    pub fn with_paths(queue_path: PathBuf, config_path: Option<PathBuf>) -> Self {
        let initial_config = config_path.as_deref().and_then(load_config_from_disk);
        Self {
            inner: Arc::new(Inner {
                queue: AuditEventQueue::new(queue_path),
                config_path,
                config: RwLock::new(initial_config),
                http: provider_http_client(),
                flush_lock: AsyncMutex::new(()),
                shutdown_tx: AsyncMutex::new(None),
            }),
        }
    }

    pub fn for_vault(vault_path: &Path) -> Self {
        let slug = vault_path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("default");
        let base = baluard_core::paths::data_dir();
        let queue_path = base.join("audit-queues").join(format!("{slug}.json"));
        let config_path = base.join("audit-configs").join(format!("{slug}.json"));
        Self::with_paths(queue_path, Some(config_path))
    }

    pub fn configure(&self, config: Option<AuditServerConfig>) {
        let mut guard = self.inner.config.write().unwrap_or_else(|e| e.into_inner());
        *guard = config;
    }

    /// Validate, persist (when backed by a config file), and apply audit config.
    pub async fn configure_and_save(
        &self,
        config: Option<AuditServerConfig>,
    ) -> Result<AuditReporterStatus, String> {
        if let Some(ref cfg) = config {
            validate_endpoint_url(&cfg.endpoint_url)?;
        }
        if let Some(ref path) = self.inner.config_path {
            match &config {
                Some(cfg) => save_config_to_disk(path, cfg)?,
                None => {
                    if path.exists() {
                        std::fs::remove_file(path)
                            .map_err(|e| format!("remove audit config: {e}"))?;
                    }
                }
            }
        }
        let should_run = config.as_ref().is_some_and(|c| c.enabled);
        self.configure(config);
        if should_run {
            self.start_periodic_flush().await;
        } else {
            self.stop_periodic_flush().await;
        }
        Ok(self.status())
    }

    pub fn config(&self) -> Option<AuditServerConfig> {
        self.inner
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn is_enabled(&self) -> bool {
        self.inner
            .config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|c| c.enabled)
    }

    pub fn status(&self) -> AuditReporterStatus {
        let cfg = self.config();
        let enabled = cfg.as_ref().is_some_and(|c| c.enabled);
        let configured = cfg.is_some();
        AuditReporterStatus {
            enabled,
            configured,
            config: cfg,
            queued_events: self.queue_len(),
        }
    }

    pub fn queue_len(&self) -> usize {
        self.inner.queue.len()
    }

    /// Sign and enqueue an event using the vault's cached Ed25519 device signing key.
    /// Fast-path no-op when disabled or unconfigured.
    pub fn record_for_vault(
        &self,
        vault_path: &Path,
        device_id: Uuid,
        draft: AuditEventDraft,
    ) -> bool {
        if !self.is_enabled() {
            return false;
        }
        let Some(key) =
            baluard_core::vault::handle::cached_device_signing_key(vault_path, device_id)
        else {
            return false;
        };
        self.record(&key, draft)
    }

    /// Sign and enqueue an event if reporting is enabled.
    /// Returns `true` if queued, `false` if disabled or failed (never blocks callers).
    pub fn record(&self, signing_key: &SigningKey, draft: AuditEventDraft) -> bool {
        let Some(cfg) = self.config() else {
            return false;
        };
        if !cfg.enabled {
            return false;
        }
        let now = format_rfc3339_utc_micros(SystemTime::now());
        let Ok(signed) = sign_audit_event(draft, &cfg, signing_key, Some(now)) else {
            return false;
        };
        self.inner.queue.enqueue(signed).is_ok()
    }

    /// Flush one batch immediately. Safe to invoke on sync completion or vault lock.
    pub async fn flush_now(&self) -> FlushOutcome {
        let Some(cfg) = self.config() else {
            return FlushOutcome::Disabled;
        };
        if !cfg.enabled {
            return FlushOutcome::Disabled;
        }
        let _guard = self.inner.flush_lock.lock().await;
        self.inner.queue.flush_once(&self.inner.http, &cfg).await
    }

    /// Start periodic background flushing while the vault is unlocked.
    pub async fn start_periodic_flush(&self) {
        self.stop_periodic_flush().await;
        let Some(cfg) = self.config() else {
            return;
        };
        if !cfg.enabled || cfg.flush_interval_secs == 0 {
            return;
        }
        let (tx, mut rx) = watch::channel(false);
        *self.inner.shutdown_tx.lock().await = Some(tx);

        let reporter = self.clone();
        let interval = Duration::from_secs(cfg.flush_interval_secs.max(1));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let _ = reporter.flush_now().await;
                    }
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    /// Stop the periodic flush loop if running.
    pub async fn stop_periodic_flush(&self) {
        if let Some(tx) = self.inner.shutdown_tx.lock().await.take() {
            let _ = tx.send(true);
        }
    }
}

fn load_config_from_disk(path: &Path) -> Option<AuditServerConfig> {
    let bytes = std::fs::read(path).ok()?;
    let cfg: AuditServerConfig = serde_json::from_slice(&bytes).ok()?;
    if validate_endpoint_url(&cfg.endpoint_url).is_err() {
        return None;
    }
    Some(cfg)
}

fn save_config_to_disk(path: &Path, cfg: &AuditServerConfig) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("create audit config dir: {e}"))?;
    }
    let data = serde_json::to_vec(cfg).map_err(|e| format!("encode audit config: {e}"))?;
    baluard_core::secret_file::write_secret_file(path, &data)
        .map_err(|e| format!("write audit config: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use baluard_core::audit_client::EventPhase;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_one_shot_http(status_line: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn disabled_reporter_is_noop() {
        let dir = tempfile::tempdir().expect("tempdir");
        let qpath = dir.path().join("audit-queue.json");
        let reporter = AuditReporter::new(qpath.clone());
        let key = SigningKey::from_bytes(&[9u8; 32]);

        assert!(!reporter.record(
            &key,
            AuditEventDraft {
                event_type: 1100,
                ..Default::default()
            }
        ));
        assert!(!qpath.exists());
        assert_eq!(reporter.flush_now().await, FlushOutcome::Disabled);
    }

    #[tokio::test]
    async fn outage_defers_and_recovery_flushes_queue() {
        let dir = tempfile::tempdir().expect("tempdir");
        let qpath = dir.path().join("audit-queue.json");
        let reporter = AuditReporter::new(qpath);
        let key = SigningKey::from_bytes(&[5u8; 32]);

        // Start pointing at a failing server (503).
        let fail_url = spawn_one_shot_http("503 Service Unavailable", r#"{"error":"down"}"#).await;
        reporter.configure(Some(AuditServerConfig {
            endpoint_url: fail_url,
            org_id: "org-1".to_owned(),
            actor_id: "alice".to_owned(),
            device_id: "dev-1".to_owned(),
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 60,
        }));

        assert!(reporter.record(
            &key,
            AuditEventDraft {
                event_type: 1100,
                phase: EventPhase::Outcome,
                item_id: Some("item-1".to_owned()),
                ..Default::default()
            }
        ));
        assert_eq!(reporter.queue_len(), 1);

        match reporter.flush_now().await {
            FlushOutcome::Deferred { reason } => assert!(reason.contains("503")),
            other => panic!("expected Deferred, got {other:?}"),
        }
        assert_eq!(reporter.queue_len(), 1);

        // Switch to healthy server (200) and verify drain.
        let ok_url =
            spawn_one_shot_http("200 OK", r#"{"accepted":1,"duplicate":0,"rejected":[]}"#).await;
        reporter.configure(Some(AuditServerConfig {
            endpoint_url: ok_url,
            org_id: "org-1".to_owned(),
            actor_id: "alice".to_owned(),
            device_id: "dev-1".to_owned(),
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 60,
        }));

        assert_eq!(
            reporter.flush_now().await,
            FlushOutcome::Flushed {
                accepted: 1,
                duplicate: 0,
                rejected: 0,
            }
        );
        assert_eq!(reporter.queue_len(), 0);
    }

    #[tokio::test]
    async fn config_persists_validates_and_clears() {
        let dir = tempfile::tempdir().expect("tempdir");
        let qpath = dir.path().join("q.json");
        let cpath = dir.path().join("cfg.json");
        let reporter = AuditReporter::with_paths(qpath.clone(), Some(cpath.clone()));

        assert!(!reporter.status().enabled);
        assert!(!reporter.status().configured);

        let bad = AuditServerConfig {
            endpoint_url: "http://audit.acme.com".to_owned(),
            org_id: "org-1".to_owned(),
            actor_id: "alice".to_owned(),
            device_id: "dev-1".to_owned(),
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 0,
        };
        assert!(reporter.configure_and_save(Some(bad)).await.is_err());
        assert!(!cpath.exists());

        let good = AuditServerConfig {
            endpoint_url: "https://audit.acme.com".to_owned(),
            org_id: "org-1".to_owned(),
            actor_id: "alice".to_owned(),
            device_id: "dev-1".to_owned(),
            enabled: true,
            batch_size: 50,
            flush_interval_secs: 0,
        };
        let status = reporter
            .configure_and_save(Some(good.clone()))
            .await
            .expect("save");
        assert!(status.enabled);
        assert!(status.configured);
        assert!(cpath.exists());

        // Fresh reporter reloads persisted config.
        let reloaded = AuditReporter::with_paths(qpath, Some(cpath.clone()));
        assert_eq!(reloaded.config(), Some(good));

        // Clearing removes the file and disables reporting.
        let cleared = reloaded.configure_and_save(None).await.expect("clear");
        assert!(!cleared.enabled);
        assert!(!cleared.configured);
        assert!(!cpath.exists());
    }

    #[tokio::test]
    #[ignore = "requires live baluard-server via BALUARD_AUDIT_E2E_URL, BALUARD_AUDIT_E2E_ORG_ID, BALUARD_AUDIT_E2E_TOKEN"]
    async fn cross_repo_live_server_roundtrip() {
        use baluard_core::audit_client::{event_types, sign_audit_event};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD as BASE64;

        let url = std::env::var("BALUARD_AUDIT_E2E_URL").expect("BALUARD_AUDIT_E2E_URL");
        let org_id = std::env::var("BALUARD_AUDIT_E2E_ORG_ID").expect("BALUARD_AUDIT_E2E_ORG_ID");
        let token = std::env::var("BALUARD_AUDIT_E2E_TOKEN").expect("BALUARD_AUDIT_E2E_TOKEN");

        let dir = tempfile::tempdir().expect("tempdir");
        let qpath = dir.path().join("e2e-queue.json");
        let reporter = AuditReporter::new(qpath);
        let key = SigningKey::from_bytes(&[42u8; 32]);
        let pubkey_b64 = BASE64.encode(key.verifying_key().to_bytes());
        let device_id = "dev-e2e-1";
        let actor_id = "alice-e2e";

        // 1. Register enrolled device Ed25519 key via POST /v1/roster.
        let http = reqwest::Client::new();
        let roster_resp = http
            .post(format!("{}/v1/roster", url.trim_end_matches('/')))
            .bearer_auth(&token)
            .json(&serde_json::json!({
                "keys": [{
                    "device_id": device_id,
                    "member_id": actor_id,
                    "ed25519_pubkey_b64": pubkey_b64,
                }]
            }))
            .send()
            .await
            .expect("POST /v1/roster");
        assert!(
            roster_resp.status().is_success(),
            "roster failed: {}",
            roster_resp.status()
        );

        let cfg = AuditServerConfig {
            endpoint_url: url.clone(),
            org_id: org_id.clone(),
            actor_id: actor_id.to_owned(),
            device_id: device_id.to_owned(),
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 0,
        };
        reporter.configure(Some(cfg.clone()));

        // 2. Record 4 client events across the lifecycle and flush to live server.
        assert!(reporter.record(
            &key,
            AuditEventDraft {
                event_type: event_types::VAULT_UNLOCKED,
                phase: EventPhase::Outcome,
                ..Default::default()
            }
        ));
        assert!(reporter.record(
            &key,
            AuditEventDraft {
                event_type: event_types::ITEM_CREATED,
                phase: EventPhase::Outcome,
                item_id: Some("item-e2e-1".to_owned()),
                collection_id: Some("col-e2e-1".to_owned()),
                ..Default::default()
            }
        ));
        assert!(reporter.record(
            &key,
            AuditEventDraft {
                event_type: event_types::ITEM_UPDATED,
                phase: EventPhase::Outcome,
                item_id: Some("item-e2e-1".to_owned()),
                ..Default::default()
            }
        ));
        assert!(reporter.record(
            &key,
            AuditEventDraft {
                event_type: event_types::VAULT_LOCKED,
                phase: EventPhase::Outcome,
                ..Default::default()
            }
        ));
        assert_eq!(reporter.queue_len(), 4);

        let first_flush = reporter.flush_now().await;
        assert_eq!(
            first_flush,
            FlushOutcome::Flushed {
                accepted: 4,
                duplicate: 0,
                rejected: 0,
            }
        );
        assert_eq!(reporter.queue_len(), 0);

        // 3. Verify idempotency by replaying a signed event twice.
        let now = format_rfc3339_utc_micros(SystemTime::now());
        let dup_event = sign_audit_event(
            AuditEventDraft {
                event_type: event_types::ITEM_DELETED,
                phase: EventPhase::Outcome,
                item_id: Some("item-e2e-2".to_owned()),
                ..Default::default()
            },
            &cfg,
            &key,
            Some(now),
        )
        .expect("sign dup");
        reporter
            .inner
            .queue
            .enqueue(dup_event.clone())
            .expect("enqueue 1");
        assert_eq!(
            reporter.flush_now().await,
            FlushOutcome::Flushed {
                accepted: 1,
                duplicate: 0,
                rejected: 0,
            }
        );
        reporter
            .inner
            .queue
            .enqueue(dup_event)
            .expect("enqueue 2");
        assert_eq!(
            reporter.flush_now().await,
            FlushOutcome::Flushed {
                accepted: 0,
                duplicate: 1,
                rejected: 0,
            }
        );

        // 4. Verify the server hash chain over the whole org history.
        let verify_resp = http
            .get(format!("{}/v1/events/verify", url.trim_end_matches('/')))
            .bearer_auth(&token)
            .send()
            .await
            .expect("GET /v1/events/verify");
        assert!(verify_resp.status().is_success());
        let verify: serde_json::Value = verify_resp.json().await.expect("verify json");
        assert_eq!(verify["valid"], true, "verify={verify}");
        // 1 bootstrap token created + 1 roster update + 5 distinct client events.
        assert_eq!(verify["head_seq"], 7, "verify={verify}");
        assert!(verify["first_broken_seq"].is_null(), "verify={verify}");
    }
}
