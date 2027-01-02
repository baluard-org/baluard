//! Client-side enterprise audit event signing and offline queue.
//!
//! Wire-compatible with `baluard-server`'s `POST /v1/events/collect` contract
//! (`enterprise-server-event-contract.md`, ADR 0131).
//!
//! Delivery is strictly best-effort: queue failures, network outages, and
//! server errors never block or lock out vault operations.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::Signer;
pub use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::BaluardError;

pub const CLIENT_SIGNING_DOMAIN: &str = "baluard-audit-event/v1";
pub const MAX_COLLECT_BATCH_SIZE: usize = 100;
pub const MAX_QUEUE_EVENTS: usize = 10_000;
pub const DEFAULT_FLUSH_INTERVAL_SECS: u64 = 60;
pub const DEFAULT_FLUSH_TIMEOUT_SECS: u64 = 5;

/// Append-only numeric event codes from `enterprise-server-event-contract.md`.
pub mod event_types {
    pub const VAULT_UNLOCKED: i32 = 1002;
    pub const VAULT_LOCKED: i32 = 1003;
    pub const ITEM_CREATED: i32 = 1100;
    pub const ITEM_UPDATED: i32 = 1101;
    pub const ITEM_DELETED: i32 = 1102;
    pub const ITEM_RESTORED: i32 = 1103;
}

/// Event lifecycle phase matching `baluard-server`'s `EventPhase`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EventPhase {
    Attempt,
    #[default]
    Outcome,
    Rejected,
}

impl EventPhase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attempt => "attempt",
            Self::Outcome => "outcome",
            Self::Rejected => "rejected",
        }
    }
}

/// Optional enterprise audit server configuration. Disabled by default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditServerConfig {
    pub endpoint_url: String,
    pub org_id: String,
    pub actor_id: String,
    pub device_id: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_flush_interval_secs")]
    pub flush_interval_secs: u64,
}

fn default_enabled() -> bool {
    true
}

fn default_batch_size() -> usize {
    MAX_COLLECT_BATCH_SIZE
}

fn default_flush_interval_secs() -> u64 {
    DEFAULT_FLUSH_INTERVAL_SECS
}

impl AuditServerConfig {
    pub fn effective_batch_size(&self) -> usize {
        self.batch_size.clamp(1, MAX_COLLECT_BATCH_SIZE)
    }

    pub fn collect_url(&self) -> String {
        let base = self.endpoint_url.trim().trim_end_matches('/');
        format!("{base}/v1/events/collect")
    }
}

/// Caller-supplied fields before signing and queuing.
#[derive(Debug, Clone, Default)]
pub struct AuditEventDraft {
    pub event_type: i32,
    pub phase: EventPhase,
    pub correlation_id: Option<String>,
    pub item_id: Option<String>,
    pub collection_id: Option<String>,
    pub group_id: Option<String>,
    pub policy_id: Option<String>,
    pub sealed_meta_key_epoch: Option<String>,
    pub sealed_meta: Option<String>,
}

/// Signed event envelope sent verbatim to `POST /v1/events/collect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedAuditEvent {
    pub org_id: String,
    pub idempotency_id: String,
    pub event_type: i32,
    pub phase: EventPhase,
    pub correlation_id: Option<String>,
    pub actor_id: String,
    pub device_id: String,
    pub item_id: Option<String>,
    pub collection_id: Option<String>,
    pub group_id: Option<String>,
    pub policy_id: Option<String>,
    pub client_occurred_at: Option<String>,
    pub sealed_meta_key_epoch: Option<String>,
    pub sealed_meta: Option<String>,
    pub device_sig: String,
}

// Fixed field order matches baluard-server/src/contract.rs CanonicalClientFields.
#[derive(Serialize)]
struct CanonicalClientFields<'a> {
    org_id: &'a str,
    idempotency_id: &'a str,
    event_type: i32,
    phase: &'a str,
    correlation_id: Option<&'a str>,
    actor_id: &'a str,
    device_id: &'a str,
    item_id: Option<&'a str>,
    collection_id: Option<&'a str>,
    group_id: Option<&'a str>,
    policy_id: Option<&'a str>,
    client_occurred_at: Option<&'a str>,
    sealed_meta_key_epoch: Option<&'a str>,
    sealed_meta: Option<&'a str>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CollectResponse {
    pub accepted: usize,
    pub duplicate: usize,
    #[serde(default)]
    pub rejected: Vec<RejectedEvent>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RejectedEvent {
    pub idempotency_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlushOutcome {
    Disabled,
    Empty,
    Flushed {
        accepted: usize,
        duplicate: usize,
        rejected: usize,
    },
    Deferred {
        reason: String,
    },
}

/// Allow `https://` everywhere; allow `http://` only for loopback testing/local dev.
pub fn validate_endpoint_url(raw: &str) -> Result<(), String> {
    let url =
        reqwest::Url::parse(raw.trim()).map_err(|_| "invalid audit endpoint URL".to_owned())?;
    match url.scheme() {
        "https" => Ok(()),
        "http" => {
            let is_loopback = matches!(
                url.host_str(),
                Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
            );
            if is_loopback {
                Ok(())
            } else {
                Err(
                    "audit endpoint must use https:// (http:// is allowed only on loopback)"
                        .to_owned(),
                )
            }
        }
        _ => Err("audit endpoint scheme must be https://".to_owned()),
    }
}

/// Format a `SystemTime` as RFC 3339 UTC with microsecond precision
/// (matching `chrono::SecondsFormat::Micros` on `baluard-server`).
pub fn format_rfc3339_utc_micros(time: SystemTime) -> String {
    let dur = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs();
    let micros = dur.subsec_micros();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micros:06}Z")
}

// Howard Hinnant's Gregorian civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

pub fn canonical_client_payload(event: &SignedAuditEvent) -> Result<Vec<u8>, serde_json::Error> {
    let fields = CanonicalClientFields {
        org_id: &event.org_id,
        idempotency_id: &event.idempotency_id,
        event_type: event.event_type,
        phase: event.phase.as_str(),
        correlation_id: event.correlation_id.as_deref(),
        actor_id: &event.actor_id,
        device_id: &event.device_id,
        item_id: event.item_id.as_deref(),
        collection_id: event.collection_id.as_deref(),
        group_id: event.group_id.as_deref(),
        policy_id: event.policy_id.as_deref(),
        client_occurred_at: event.client_occurred_at.as_deref(),
        sealed_meta_key_epoch: event.sealed_meta_key_epoch.as_deref(),
        sealed_meta: event.sealed_meta.as_deref(),
    };
    let body = serde_json::to_vec(&fields)?;
    let mut out = Vec::with_capacity(CLIENT_SIGNING_DOMAIN.len() + 1 + body.len());
    out.extend_from_slice(CLIENT_SIGNING_DOMAIN.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn sign_audit_event(
    draft: AuditEventDraft,
    config: &AuditServerConfig,
    signing_key: &SigningKey,
    client_occurred_at: Option<String>,
) -> Result<SignedAuditEvent, BaluardError> {
    let mut event = SignedAuditEvent {
        org_id: config.org_id.clone(),
        idempotency_id: Uuid::new_v4().to_string(),
        event_type: draft.event_type,
        phase: draft.phase,
        correlation_id: draft.correlation_id,
        actor_id: config.actor_id.clone(),
        device_id: config.device_id.clone(),
        item_id: draft.item_id,
        collection_id: draft.collection_id,
        group_id: draft.group_id,
        policy_id: draft.policy_id,
        client_occurred_at,
        sealed_meta_key_epoch: draft.sealed_meta_key_epoch,
        sealed_meta: draft.sealed_meta,
        device_sig: String::new(),
    };
    let payload = canonical_client_payload(&event).map_err(|e| {
        BaluardError::Io(std::io::Error::other(format!(
            "serialize audit event payload: {e}"
        )))
    })?;
    let sig = signing_key.sign(&payload);
    event.device_sig = BASE64.encode(sig.to_bytes());
    Ok(event)
}

/// Bounded, file-backed FIFO queue for outbound signed audit events.
#[derive(Debug)]
pub struct AuditEventQueue {
    path: PathBuf,
    max_events: usize,
    lock: Mutex<()>,
}

impl AuditEventQueue {
    pub fn new(path: PathBuf) -> Self {
        Self::with_capacity(path, MAX_QUEUE_EVENTS)
    }

    pub fn with_capacity(path: PathBuf, max_events: usize) -> Self {
        Self {
            path,
            max_events: max_events.max(1),
            lock: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn enqueue(&self, event: SignedAuditEvent) -> Result<(), BaluardError> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = load_queue_locked(&self.path);
        items.push(event);
        if items.len() > self.max_events {
            let overflow = items.len() - self.max_events;
            items.drain(0..overflow);
        }
        save_queue_locked(&self.path, &items)
    }

    pub fn peek_batch(&self, max: usize) -> Vec<SignedAuditEvent> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = load_queue_locked(&self.path);
        let take = max.min(items.len());
        items.truncate(take);
        items
    }

    pub fn acknowledge(&self, processed_ids: &[String]) -> Result<usize, BaluardError> {
        if processed_ids.is_empty() {
            return Ok(0);
        }
        let id_set: HashSet<&str> = processed_ids.iter().map(String::as_str).collect();
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut items = load_queue_locked(&self.path);
        let before = items.len();
        items.retain(|e| !id_set.contains(e.idempotency_id.as_str()));
        let removed = before - items.len();
        if removed > 0 {
            save_queue_locked(&self.path, &items)?;
        }
        Ok(removed)
    }

    pub fn len(&self) -> usize {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        load_queue_locked(&self.path).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Flush one batch to the audit server. Never returns an error that blocks vault work.
    pub async fn flush_once(
        &self,
        http: &reqwest::Client,
        config: &AuditServerConfig,
    ) -> FlushOutcome {
        if !config.enabled {
            return FlushOutcome::Disabled;
        }
        if let Err(reason) = validate_endpoint_url(&config.endpoint_url) {
            return FlushOutcome::Deferred { reason };
        }
        let batch = self.peek_batch(config.effective_batch_size());
        if batch.is_empty() {
            return FlushOutcome::Empty;
        }

        let sent_ids: Vec<String> = batch.iter().map(|e| e.idempotency_id.clone()).collect();
        let body = serde_json::json!({ "events": batch });

        let resp = match http
            .post(config.collect_url())
            .timeout(Duration::from_secs(DEFAULT_FLUSH_TIMEOUT_SECS))
            .json(&body)
            .send()
            .await
        {
            Ok(r) => r,
            Err(err) => {
                return FlushOutcome::Deferred {
                    reason: format!("network error: {err}"),
                };
            }
        };

        let status = resp.status();
        if status.is_server_error()
            || status == reqwest::StatusCode::REQUEST_TIMEOUT
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            return FlushOutcome::Deferred {
                reason: format!("server returned HTTP {}", status.as_u16()),
            };
        }
        if !status.is_success() {
            return FlushOutcome::Deferred {
                reason: format!("unexpected HTTP {}", status.as_u16()),
            };
        }

        let parsed: CollectResponse = match resp.json().await {
            Ok(p) => p,
            Err(err) => {
                return FlushOutcome::Deferred {
                    reason: format!("invalid response body: {err}"),
                };
            }
        };

        // Server processed every event in this batch (accepted, duplicate, or permanently rejected).
        let _ = self.acknowledge(&sent_ids);

        FlushOutcome::Flushed {
            accepted: parsed.accepted,
            duplicate: parsed.duplicate,
            rejected: parsed.rejected.len(),
        }
    }
}

fn load_queue_locked(path: &Path) -> Vec<SignedAuditEvent> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_queue_locked(path: &Path, items: &[SignedAuditEvent]) -> Result<(), BaluardError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            BaluardError::Io(std::io::Error::other(format!(
                "create audit queue dir: {e}"
            )))
        })?;
    }
    let data = serde_json::to_vec(items)
        .map_err(|e| BaluardError::Io(std::io::Error::other(format!("encode audit queue: {e}"))))?;
    crate::secret_file::write_secret_file(path, &data)
        .map_err(|e| BaluardError::Io(std::io::Error::other(format!("write audit queue: {e}"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};

    fn test_config(url: &str) -> AuditServerConfig {
        AuditServerConfig {
            endpoint_url: url.to_owned(),
            org_id: "org-1".to_owned(),
            actor_id: "alice".to_owned(),
            device_id: "dev-1".to_owned(),
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 60,
        }
    }

    #[test]
    fn format_rfc3339_epoch_and_known_date() {
        assert_eq!(
            format_rfc3339_utc_micros(UNIX_EPOCH),
            "1970-01-01T00:00:00.000000Z"
        );
        // 2027-01-01T00:00:00.123456Z
        let t = UNIX_EPOCH + Duration::new(1_798_761_600, 123_456_789);
        assert_eq!(format_rfc3339_utc_micros(t), "2027-01-01T00:00:00.123456Z");
    }

    #[test]
    fn signed_event_verifies_against_canonical_payload() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let cfg = test_config("https://audit.example.com");
        let ev = sign_audit_event(
            AuditEventDraft {
                event_type: 1100,
                phase: EventPhase::Outcome,
                item_id: Some("item-9".to_owned()),
                ..Default::default()
            },
            &cfg,
            &key,
            Some("2027-01-01T00:00:00.000000Z".to_owned()),
        )
        .expect("sign");

        let payload = canonical_client_payload(&ev).expect("payload");
        assert!(payload.starts_with(b"baluard-audit-event/v1\n"));
        let sig_bytes = BASE64.decode(&ev.device_sig).expect("b64");
        let sig = Signature::from_slice(&sig_bytes).expect("sig");
        key.verifying_key().verify(&payload, &sig).expect("verify");
    }

    #[test]
    fn queue_persists_evicts_oldest_and_acknowledges() {
        let dir = tempfile::tempdir().expect("tempdir");
        let queue = AuditEventQueue::with_capacity(dir.path().join("q.json"), 2);
        let key = SigningKey::from_bytes(&[1u8; 32]);
        let cfg = test_config("https://audit.example.com");

        let e1 = sign_audit_event(
            AuditEventDraft {
                event_type: 1100,
                ..Default::default()
            },
            &cfg,
            &key,
            None,
        )
        .unwrap();
        let e2 = sign_audit_event(
            AuditEventDraft {
                event_type: 1101,
                ..Default::default()
            },
            &cfg,
            &key,
            None,
        )
        .unwrap();
        let e3 = sign_audit_event(
            AuditEventDraft {
                event_type: 1102,
                ..Default::default()
            },
            &cfg,
            &key,
            None,
        )
        .unwrap();

        queue.enqueue(e1).unwrap();
        queue.enqueue(e2.clone()).unwrap();
        queue.enqueue(e3.clone()).unwrap();

        assert_eq!(queue.len(), 2);
        let batch = queue.peek_batch(10);
        assert_eq!(batch[0].idempotency_id, e2.idempotency_id);
        assert_eq!(batch[1].idempotency_id, e3.idempotency_id);

        assert_eq!(queue.acknowledge(&[e2.idempotency_id]).unwrap(), 1);
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn endpoint_url_requires_https_except_loopback() {
        assert!(validate_endpoint_url("https://audit.acme.com").is_ok());
        assert!(validate_endpoint_url("http://127.0.0.1:8080").is_ok());
        assert!(validate_endpoint_url("http://localhost:8080").is_ok());
        assert!(validate_endpoint_url("http://[::1]:8080").is_ok());
        assert!(validate_endpoint_url("http://audit.acme.com").is_err());
        assert!(validate_endpoint_url("ftp://audit.acme.com").is_err());
    }
}
