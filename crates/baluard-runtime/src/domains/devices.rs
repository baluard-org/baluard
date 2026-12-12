//! Devices domain handle: roster, enrollment, PQ epochs, health, attachments, message board.

use std::path::PathBuf;
use zeroize::Zeroize;

use crate::state::{VaultState, compact_keep_pins};

/// In-memory state for a new device awaiting Owner approval over the message bus (ADR 0120).
pub(crate) struct PendingRemoteEnrollState {
    req_id: String,
    device_id: uuid::Uuid,
    epoch: u64,
    kek: zeroize::Zeroizing<[u8; 32]>,
    x25519_secret_bytes: zeroize::Zeroizing<[u8; 32]>,
    ed25519_signing_bytes: zeroize::Zeroizing<[u8; 32]>,
    hybrid_seed: Option<zeroize::Zeroizing<[u8; 32]>>,
    started_at: u64,
}

#[derive(Clone, Copy)]
pub struct DevicesHandle<'a>(pub(crate) &'a VaultState);

impl<'a> DevicesHandle<'a> {
    pub(crate) fn line_ack_path(vault_id: uuid::Uuid) -> std::path::PathBuf {
        baluard_core::paths::data_dir()
            .join("attachment-line")
            .join(format!("{vault_id}.json"))
    }

    pub(crate) fn read_line_ack(vault_id: uuid::Uuid) -> Option<String> {
        let raw = std::fs::read_to_string(Self::line_ack_path(vault_id)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v.get("tip")?.as_str().map(String::from)
    }

    pub(crate) fn write_line_ack(vault_id: uuid::Uuid, tip: &str) -> Result<(), String> {
        let path = Self::line_ack_path(vault_id);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("ack dir: {e}"))?;
        }
        let body = serde_json::json!({ "tip": tip }).to_string();
        std::fs::write(&path, body).map_err(|e| format!("ack write: {e}"))
    }

    /// Machine-local acknowledgment of the message-board tip this
    /// device has accepted, keyed by vault id. Per-device view state,
    /// deliberately outside the vault so another device's acceptance
    /// cannot silence this one's notice.
    pub(crate) fn board_ack_path(vault_id: uuid::Uuid) -> std::path::PathBuf {
        baluard_core::paths::data_dir()
            .join("msg-board")
            .join(format!("{vault_id}.json"))
    }

    pub(crate) fn read_board_ack(vault_id: uuid::Uuid) -> Option<String> {
        let raw = std::fs::read_to_string(Self::board_ack_path(vault_id)).ok()?;
        let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
        v.get("tip")?.as_str().map(String::from)
    }

    pub(crate) fn write_board_ack(vault_id: uuid::Uuid, tip: &str) -> Result<(), String> {
        let path = Self::board_ack_path(vault_id);
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("ack dir: {e}"))?;
        }
        let body = serde_json::json!({ "tip": tip }).to_string();
        std::fs::write(&path, body).map_err(|e| format!("ack write: {e}"))
    }

    /// Generate an SSH keypair. Payload: JSON
    /// {"type": "mldsa44-ed25519"|"ed25519"|"ecdsa256", "comment": "..."}.
    /// The type field is required - a typo must not silently pick a
    /// different algorithm.
    /// Returns JSON {"public_key": "ssh-ed25519 ...", "fingerprint": "SHA256:...", "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----\n..."}
    /// Key material stays in the daemon process; only formatted strings cross IPC.
    ///
    /// L7 fix: RSA 4096 was removed. The `rsa` crate has RUSTSEC-2023-0071
    /// (Marvin Attack, timing sidechannel, no upstream fix), pulled in
    /// transitively by `ssh-key`'s `rsa` feature. The post-quantum hybrid
    /// (default), Ed25519, and ECDSA P-256 cover modern needs; RSA 4096 SSH keys are legacy
    /// compat only and the audit's "must-fix" recommendation was to
    /// drop the feature.
    pub async fn ssh_generate_key(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let key_type = v["type"].as_str().unwrap_or_default();
        let comment = v["comment"].as_str().unwrap_or_default();
        Self::ssh_keygen_material(key_type, comment)
    }

    /// Key generation is vault-independent, so callers and tests drive
    /// it without a state instance.
    pub fn ssh_keygen_material(key_type: &str, comment: &str) -> Result<String, String> {
        // Fail closed on an absent or empty type: every caller states
        // its algorithm explicitly, so a missing field is a bug, not a
        // default to silently expand.
        let key_type = if key_type.is_empty() {
            return Err(
                "Missing SSH key type. Use mldsa44-ed25519 (post-quantum, default), ed25519, ecdsa256, ecdsa384, ecdsa521, rsa, or rsa3072"
                    .to_string(),
            );
        } else {
            key_type
        };

        // Validate key type early. The classical set covers every
        // mainstream algorithm (Ed25519, Rsa3072/Rsa4096, P-256/384/521)
        // alongside the PQ hybrid default.
        if !matches!(
            key_type,
            baluard_core::crypto::ssh_hybrid::SSH_HYBRID_KEY_TYPE
                | "ed25519"
                | "ecdsa256"
                | "ecdsa384"
                | "ecdsa521"
                | "rsa"
                | "rsa3072"
        ) {
            return Err(format!(
                "Unknown SSH key type: {key_type}. Use mldsa44-ed25519 (post-quantum, default), ed25519, ecdsa256, ecdsa384, ecdsa521, rsa, or rsa3072"
            ));
        }

        if key_type == baluard_core::crypto::ssh_hybrid::SSH_HYBRID_KEY_TYPE {
            let m = baluard_core::crypto::ssh_hybrid::generate_keypair(comment);
            let result = serde_json::json!({
                "public_key": m.public_key,
                "fingerprint": m.fingerprint,
                "private_key": m.private_key_openssh.as_str(),
            });
            return serde_json::to_string(&result).map_err(|e| format!("JSON serialization: {e}"));
        }

        // Generate keypair using system CSRNG
        // For Ed25519: construct from raw 32-byte seed (fast, no trait compat issues)
        // For RSA/ECDSA: use ssh_key's built-in random via a rand_core adapter

        // Adapter: rand 0.8 OsRng -> ssh_key::rand_core 0.10 traits
        // OsRng never fails, so we use Infallible as the error type
        use std::convert::Infallible;
        struct Adapter;
        impl ssh_key::rand_core::TryRng for Adapter {
            type Error = Infallible;
            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                let mut b = [0u8; 4];
                getrandom::fill(&mut b).expect("os entropy");
                Ok(u32::from_le_bytes(b))
            }
            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                let mut b = [0u8; 8];
                getrandom::fill(&mut b).expect("os entropy");
                Ok(u64::from_le_bytes(b))
            }
            fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
                getrandom::fill(dst).expect("os entropy");
                Ok(())
            }
        }
        impl ssh_key::rand_core::TryCryptoRng for Adapter {}
        let private_key = if key_type == "rsa" || key_type == "rsa3072" {
            // RSA 4096 for strict hosts (GitHub's 2026 policy among them
            // requires it); 3072 remains OpenSSH's default size for hosts
            // with older guidance.
            let bits = if key_type == "rsa" { 4096 } else { 3072 };
            let kp = ssh_key::private::RsaKeypair::random(&mut Adapter, bits)
                .map_err(|e| format!("RSA key generation failed: {e}"))?;
            ssh_key::private::PrivateKey::new(ssh_key::private::KeypairData::Rsa(kp), String::new())
                .map_err(|e| format!("RSA key construction failed: {e}"))?
        } else if key_type == "ed25519" {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("os entropy");
            let kp = ssh_key::private::Ed25519Keypair::from_seed(&seed);
            ssh_key::private::PrivateKey::new(
                ssh_key::private::KeypairData::Ed25519(kp),
                String::new(),
            )
            .map_err(|e| format!("Ed25519 key construction failed: {e}"))?
        } else {
            // The ECDSA arm above this point is done; this covers
            // ecdsa256/ecdsa384/ecdsa521. L7's RSA-removal rationale was
            // superseded: Marvin targets RSA decryption oracles, not local
            // generation or SSH signing, and the advisory already rides
            // the ADR 0111 allow-list.
            let curve = match key_type {
                "ecdsa384" => ssh_key::EcdsaCurve::NistP384,
                "ecdsa521" => ssh_key::EcdsaCurve::NistP521,
                _ => ssh_key::EcdsaCurve::NistP256,
            };
            ssh_key::private::PrivateKey::random(&mut Adapter, ssh_key::Algorithm::Ecdsa { curve })
                .map_err(|e| format!("SSH key generation failed: {e}"))?
        };

        // Encode public key in OpenSSH format
        let public_key = private_key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("Public key encoding failed: {e}"))?;

        // Compute SHA256 fingerprint
        let fingerprint = private_key
            .public_key()
            .fingerprint(ssh_key::HashAlg::Sha256)
            .to_string();

        // Encode private key in OpenSSH PEM format (unencrypted, will be encrypted by vault)
        let private_key_pem = private_key
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|e| format!("Private key encoding failed: {e}"))?;

        let result = serde_json::json!({
            "public_key": public_key,
            "fingerprint": fingerprint,
            "private_key": private_key_pem.as_ref() as &str,
        });

        serde_json::to_string(&result).map_err(|e| format!("JSON serialization: {e}"))
    }

    // ── Generator history ──

    pub(crate) async fn list_cipher_ids_for_copy(&self) -> Result<Vec<uuid::Uuid>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Source vault is not open")?;
        if !handle.is_unlocked() {
            return Err("Source vault is locked. Unlock it first.".into());
        }
        Ok(handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|m| m.id)
            .collect())
    }

    pub async fn msg_board_status(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        let ack = Self::read_board_ack(vault_id);
        drop(guard);

        let status = tokio::task::spawn_blocking(
            move || -> Result<
                baluard_core::sync::msgbus::MsgBoardStatus,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.msg_board_status(&repo, "origin", ack.as_deref())
            },
        )
        .await
        .map_err(|e| format!("message board status task: {e}"))?
        .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({
            "tip": status.tip,
            "rewritten": status.rewritten,
            "foreign": status.foreign,
            "rewrite_signed": status.rewrite_signed,
            "compaction": status.compaction,
        })
        .to_string())
    }

    /// Accept the current message board as this device's baseline,
    /// clearing the compaction notice. The tip is validated against the
    /// freshly fetched board before it is recorded, so a stale Accept is
    /// refused instead of silently pinning yesterday's state.
    pub async fn msg_board_ack(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let tip = req["tip"].as_str().ok_or("missing tip")?.to_string();
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        let current = tokio::task::spawn_blocking({
            let _tip = tip.clone();
            move || -> Result<
                baluard_core::sync::msgbus::MsgBoardStatus,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.msg_board_status(&repo, "origin", None)
            }
        })
        .await
        .map_err(|e| format!("message board ack task: {e}"))?
        .map_err(|e| e.to_string())?;
        let Some(current_tip) = current.tip else {
            return Err("The message board has nothing to accept yet".into());
        };
        if current_tip != tip {
            return Err(
                "The message board changed again while you were reviewing. Check once more.".into(),
            );
        }
        Self::write_board_ack(vault_id, &current_tip)?;
        Ok(serde_json::json!({ "acknowledged": true }).to_string())
    }

    /// Compact the shared message board on demand: prune expired and
    /// over-cap entries, reset the chain, and leave a signed cleanup
    /// message other devices detect. Needs no vault unlock — only the
    /// device signing key — but other devices must be able to read the
    /// board, so this refuses on a foreign board rather than guess.
    pub async fn msg_compact(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        let report = tokio::task::spawn_blocking(
            move || -> Result<
                baluard_core::sync::msgbus::MsgCompactionReport,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.compact_message_board(&repo, "origin")
            },
        )
        .await
        .map_err(|e| format!("message board compaction task: {e}"))?
        .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({
            "compacted": report.compacted,
            "kept": report.kept,
        })
        .to_string())
    }

    fn seen_base_dir() -> PathBuf {
        #[cfg(test)]
        if std::env::var_os("BALUARD_DATA_DIR").is_none() {
            return std::env::temp_dir().join(format!("baluard-test-seen-{}", std::process::id()));
        }
        baluard_core::paths::data_dir()
    }

    fn access_seen_path(vault_id: uuid::Uuid) -> std::path::PathBuf {
        Self::seen_base_dir()
            .join("msg-board")
            .join(format!("{vault_id}-access-seen.json"))
    }

    pub(crate) fn cap_oldest_and_newest<T>(mut out: Vec<T>, max: usize) -> Vec<T> {
        if out.len() <= max {
            return out;
        }
        let oldest = max / 2;
        let newest = max - oldest;
        let tail_start = out.len() - newest;
        let mut capped = Vec::with_capacity(max);
        capped.extend(out.drain(..oldest));
        let skip = tail_start - oldest;
        capped.extend(out.into_iter().skip(skip));
        capped
    }

    fn write_seen_atomic(path: &std::path::Path, seen: &std::collections::HashMap<String, u64>) {
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Ok(raw) = serde_json::to_string(seen) {
            let file_name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("seen.json");
            let tmp = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
            if std::fs::write(&tmp, raw).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn filter_and_record_seen_requests(
        vault_id: uuid::Uuid,
        reqs: Vec<baluard_core::sync::msgbus::PendingAccessRequest>,
        now: u64,
        limit: Option<usize>,
    ) -> Vec<(baluard_core::sync::msgbus::PendingAccessRequest, u64)> {
        use baluard_core::sync::msgbus::{ACCESS_CLOCK_SKEW_SECS, ACCESS_PRUNE_SECS};
        let path = Self::access_seen_path(vault_id);
        let mut seen: std::collections::HashMap<String, u64> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let retention = ACCESS_PRUNE_SECS + ACCESS_CLOCK_SKEW_SECS;
        seen.retain(|_, ts| now.saturating_sub(*ts) <= retention);

        let mut out = Vec::new();
        for req in reqs {
            if req.at < now.saturating_sub(ACCESS_PRUNE_SECS)
                || req.at > now.saturating_add(ACCESS_CLOCK_SKEW_SECS)
            {
                continue;
            }
            let first_seen = *seen.entry(req.req_id.clone()).or_insert(now);
            let age = now.saturating_sub(first_seen);
            if age <= 300 {
                out.push((first_seen, req, 300u64.saturating_sub(age)));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.req_id.cmp(&b.1.req_id)));
        if let Some(max) = limit {
            out = Self::cap_oldest_and_newest(out, max);
        }

        Self::write_seen_atomic(&path, &seen);
        out.into_iter().map(|(_, r, ttl)| (r, ttl)).collect()
    }

    /// List pending standalone access requests from `refs/notes/baluard-msgs` (ADR 0119).
    pub async fn standalone_requests(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_path = handle.path.clone();
        let can_approve = handle.unlocked().holds_root()
            && !baluard_core::vault::space_meta::shape_flipped(&vault_path);
        if !can_approve {
            return Ok(serde_json::json!({
                "can_approve": false,
                "requests": [],
            })
            .to_string());
        }
        let vault_id = handle.vault_id;
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        let reqs = tokio::task::spawn_blocking(
            move || -> Result<
                Vec<baluard_core::sync::msgbus::PendingAccessRequest>,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.read_access_requests(&repo, "origin")
            },
        )
        .await
        .map_err(|e| format!("standalone requests task: {e}"))?
        .map_err(|e| e.to_string())?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let active = Self::filter_and_record_seen_requests(
            vault_id,
            reqs,
            now,
            Some(baluard_core::sync::msgbus::MAX_PENDING_ACCESS_REQUESTS),
        );
        let rows: Vec<serde_json::Value> = active
            .into_iter()
            .map(|(r, expires_in_secs)| {
                serde_json::json!({
                    "req_id": r.req_id,
                    "epoch": r.epoch,
                    "expires_in_secs": expires_in_secs,
                })
            })
            .collect();

        Ok(serde_json::json!({
            "can_approve": true,
            "requests": rows,
        })
        .to_string())
    }

    /// Approve a pending standalone access request using the 8-char code and master password (ADR 0119).
    pub async fn approve_standalone(&self, payload: &str) -> Result<String, String> {
        #[derive(serde::Deserialize)]
        struct ApproveStandaloneReq {
            code: String,
            password: String,
        }
        impl Drop for ApproveStandaloneReq {
            fn drop(&mut self) {
                self.code.zeroize();
                self.password.zeroize();
            }
        }
        let mut req: ApproveStandaloneReq =
            serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let code = zeroize::Zeroizing::new(std::mem::take(&mut req.code));
        let password = zeroize::Zeroizing::new(std::mem::take(&mut req.password));
        drop(req);

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_id_str = vault_id.to_string();
        let vault_path = handle.path.clone();
        if baluard_core::vault::space_meta::shape_flipped(&vault_path) {
            return Err("Standalone browser access is not available for team vaults".into());
        }
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        let unlocked = handle.unlocked();
        if !unlocked.holds_root() {
            return Err("Only vault owners can approve standalone requests".into());
        }
        let current_epoch = unlocked.sgk().map_err(|e| e.to_string())?.epoch();
        let root_key =
            zeroize::Zeroizing::new(*unlocked.root().map_err(|e| e.to_string())?.as_bytes());
        drop(guard);

        let kek = tokio::task::spawn_blocking({
            let vault_path = vault_path.clone();
            let password = zeroize::Zeroizing::new(password);
            move || baluard_core::vault::canary::derive_verified_kek_at(&vault_path, &password)
        })
        .await
        .map_err(|e| format!("verify task: {e}"))?
        .map_err(|e| match e {
            baluard_core::error::BaluardError::Crypto(
                baluard_core::error::CryptoError::DecryptFailed(m),
            ) if m == "master password incorrect" => "master password incorrect".to_string(),
            other => other.to_string(),
        })?;

        let approved_id = tokio::task::spawn_blocking(move || -> Result<String, String> {
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &vault_path,
                &device_id,
                devkey_seal.as_deref(),
            );
            let repo = engine.open_repo().map_err(|e| e.to_string())?;
            let reqs = engine
                .read_access_requests(&repo, "origin")
                .map_err(|e| e.to_string())?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let active = Self::filter_and_record_seen_requests(vault_id, reqs, now, Some(24));

            for (cand, _) in active {
                if cand.epoch != current_epoch {
                    continue;
                }
                if baluard_core::crypto::standalone_access::verify_request_tag(
                    &kek,
                    &code,
                    &vault_id_str,
                    cand.epoch,
                    cand.at,
                    &cand.eph_pub,
                    &cand.nonce,
                    &cand.tag,
                )
                .map_err(|e| e.to_string())?
                {
                    let ok = engine
                        .publish_access_grant(
                            &repo,
                            "origin",
                            &cand,
                            &root_key,
                            &kek,
                            &vault_id_str,
                        )
                        .map_err(|e| e.to_string())?;
                    if !ok {
                        return Err("Failed to publish approval to message board".into());
                    }
                    return Ok(cand.req_id);
                }
            }
            Err("No pending request matched that verification code".into())
        })
        .await
        .map_err(|e| format!("approve standalone task: {e}"))??;

        Ok(serde_json::json!({
            "approved": true,
            "req_id": approved_id,
        })
        .to_string())
    }

    /// Deny a pending standalone access request (ADR 0119).
    pub async fn deny_standalone(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let req_id = req["req_id"].as_str().ok_or("missing req_id")?.to_string();
        let epoch = req["epoch"].as_u64().ok_or("missing epoch")?;

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_path = handle.path.clone();
        if baluard_core::vault::space_meta::shape_flipped(&vault_path) {
            return Err("Standalone browser access is not available for team vaults".into());
        }
        let unlocked = handle.unlocked();
        if !unlocked.holds_root() {
            return Err("Only vault owners can deny standalone requests".into());
        }
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &vault_path,
                &device_id,
                devkey_seal.as_deref(),
            );
            let repo = engine.open_repo().map_err(|e| e.to_string())?;
            let ok = engine
                .publish_access_deny(&repo, "origin", &req_id, epoch)
                .map_err(|e| e.to_string())?;
            if !ok {
                return Err("Failed to publish denial to message board".into());
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("deny standalone task: {e}"))??;

        Ok(serde_json::json!({ "denied": true }).to_string())
    }

    fn enroll_seen_path(vault_id: uuid::Uuid) -> PathBuf {
        Self::seen_base_dir()
            .join("runtime")
            .join(format!("{vault_id}-enroll-seen.json"))
    }

    fn filter_and_record_seen_enroll_requests(
        vault_id: uuid::Uuid,
        reqs: Vec<baluard_core::sync::msgbus::PendingEnrollRequest>,
        now: u64,
        limit: Option<usize>,
    ) -> (
        Vec<(baluard_core::sync::msgbus::PendingEnrollRequest, u64)>,
        bool,
    ) {
        use baluard_core::sync::msgbus::{ENROLL_CLOCK_SKEW_SECS, ENROLL_PRUNE_SECS};
        let path = Self::enroll_seen_path(vault_id);
        let mut seen: std::collections::HashMap<String, u64> = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let retention = ENROLL_PRUNE_SECS + ENROLL_CLOCK_SKEW_SECS;
        seen.retain(|_, ts| now.saturating_sub(*ts) <= retention);

        let mut out = Vec::new();
        let mut had_clock_skewed = false;
        for req in reqs {
            if req.at < now.saturating_sub(ENROLL_PRUNE_SECS)
                || req.at > now.saturating_add(ENROLL_CLOCK_SKEW_SECS)
                || (req.payload.timestamp as i64 - req.at as i64).abs() > 60
            {
                had_clock_skewed = true;
                continue;
            }
            let first_seen = *seen.entry(req.req_id.clone()).or_insert(now);
            let age = now.saturating_sub(first_seen);
            if age <= 300 {
                out.push((first_seen, req, 300u64.saturating_sub(age)));
            } else {
                had_clock_skewed = true;
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.req_id.cmp(&b.1.req_id)));
        if let Some(max) = limit {
            out = Self::cap_oldest_and_newest(out, max);
        }

        Self::write_seen_atomic(&path, &seen);
        (
            out.into_iter().map(|(_, r, ttl)| (r, ttl)).collect(),
            had_clock_skewed,
        )
    }

    /// List pending persistent device enrollment requests from `refs/notes/baluard-msgs` (ADR 0120).
    /// Fails closed on non-Owner devices and team-shape vaults.
    pub async fn enroll_requests(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_path = handle.path.clone();
        let can_approve = handle.unlocked().holds_root()
            && !baluard_core::vault::space_meta::shape_flipped(&vault_path);
        if !can_approve {
            return Ok(serde_json::json!({
                "can_approve": false,
                "requests": [],
            })
            .to_string());
        }
        let vault_id = handle.vault_id;
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        let reqs = tokio::task::spawn_blocking(
            move || -> Result<
                Vec<baluard_core::sync::msgbus::PendingEnrollRequest>,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.read_enroll_requests(&repo, "origin")
            },
        )
        .await
        .map_err(|e| format!("enroll requests task: {e}"))?
        .map_err(|e| e.to_string())?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let (active, _) = Self::filter_and_record_seen_enroll_requests(
            vault_id,
            reqs,
            now,
            Some(baluard_core::sync::msgbus::MAX_PENDING_ENROLL_REQUESTS),
        );
        let rows: Vec<serde_json::Value> = active
            .into_iter()
            .map(|(r, expires_in_secs)| {
                serde_json::json!({
                    "req_id": r.req_id,
                    "epoch": r.payload.epoch.unwrap_or(0),
                    "expires_in_secs": expires_in_secs,
                })
            })
            .collect();

        Ok(serde_json::json!({
            "can_approve": true,
            "requests": rows,
        })
        .to_string())
    }

    /// Approve a pending persistent device enrollment request using the 8-char code and master password (ADR 0120).
    pub async fn approve_enroll(&self, payload: &str) -> Result<String, String> {
        #[derive(serde::Deserialize)]
        struct ApproveEnrollReq {
            code: String,
            password: String,
        }
        impl Drop for ApproveEnrollReq {
            fn drop(&mut self) {
                self.code.zeroize();
                self.password.zeroize();
            }
        }
        let mut req: ApproveEnrollReq =
            serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let code = zeroize::Zeroizing::new(std::mem::take(&mut req.code));
        let password = zeroize::Zeroizing::new(std::mem::take(&mut req.password));
        drop(req);

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_id_str = vault_id.to_string();
        let vault_path = handle.path.clone();
        if baluard_core::vault::space_meta::shape_flipped(&vault_path) {
            return Err("Remote device enrollment is not available for team vaults".into());
        }
        let approver_device_id = handle.device_id;
        let device_id_str = approver_device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        let unlocked = handle.unlocked();
        if !unlocked.holds_root() {
            return Err("Only vault owners can approve enrollment requests".into());
        }
        let current_epoch = unlocked.sgk().map_err(|e| e.to_string())?.epoch();
        let pre_pull_epoch = current_epoch;
        let root_key_bytes =
            zeroize::Zeroizing::new(*unlocked.root().map_err(|e| e.to_string())?.as_bytes());
        drop(guard);

        let kek = tokio::task::spawn_blocking({
            let vault_path = vault_path.clone();
            let password = password.clone();
            move || baluard_core::vault::canary::derive_verified_kek_at(&vault_path, &password)
        })
        .await
        .map_err(|e| format!("verify task: {e}"))?
        .map_err(|e| match e {
            baluard_core::error::BaluardError::Crypto(
                baluard_core::error::CryptoError::DecryptFailed(m),
            ) if m == "master password incorrect" => "master password incorrect".to_string(),
            other => other.to_string(),
        })?;

        let was_autosync_active = self.0.autosync.is_active().await;
        if was_autosync_active {
            self.0.autosync.deactivate().await;
        }
        let write_guard = self.0.inner.write().await;

        let enroll_task_res =
            tokio::task::spawn_blocking(move || -> Result<(String, String, String), String> {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id_str,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo().map_err(|e| e.to_string())?;
                engine.pull(&repo, "origin").map_err(|e| e.to_string())?;

                // BL0015: the epoch captured at unlock is stale when this
                // pull rotated; the request match must use the post-pull
                // state or every pending request is filtered out.
                let current_epoch =
                    baluard_core::device_manager::DeviceManager::load_from_vault(&vault_path)
                        .map_err(|e| e.to_string())?
                        .current_epoch();
                // Review fix (BL0015): a pull that rotated the epoch also
                // rotated the root key, while root_key_bytes and the SGK
                // above were captured pre-pull. Approving with the stale
                // key would land the new device a dead keywrap under the
                // new epoch. Abort and let the user unlock again.
                if current_epoch != pre_pull_epoch {
                    return Err("The vault changed while you were approving (keys rotated). Unlock again and retry.".into());
                }

                let reqs = engine
                    .read_enroll_requests(&repo, "origin")
                    .map_err(|e| e.to_string())?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (active, had_clock_skewed) =
                    Self::filter_and_record_seen_enroll_requests(vault_id, reqs, now, Some(24));

                let mut matches = Vec::new();
                for (cand, _) in active {
                    if cand.payload.epoch != Some(current_epoch)
                        || cand.payload.vault_id.as_deref() != Some(vault_id_str.as_str())
                    {
                        continue;
                    }
                    if baluard_core::crypto::device_enroll::verify_enroll_request_tag(
                        &kek,
                        &code,
                        &cand.payload,
                        cand.at,
                        &cand.tag,
                    )
                    .unwrap_or(false)
                    {
                        matches.push(cand);
                    }
                }
                if matches.len() > 1 {
                    return Err(
                        "Multiple pending requests matched that code; cancel and try again".into(),
                    );
                }
                let Some(cand) = matches.pop() else {
                    if had_clock_skewed {
                        return Err(
                            "No pending enrollment request matched that verification code. Check that both devices' clocks are accurate within 5 minutes."
                                .into(),
                        );
                    }
                    return Err("No pending enrollment request matched that verification code".into());
                };
                if cand.payload.name.chars().any(|c| c.is_control())
                    || cand.payload.name.chars().count() > 128
                {
                    return Err("Enrollment request carries an invalid device name".into());
                }

                // Refuse dirty tracked worktrees so commit_all and rollback
                // never sweep or discard unrelated local edits.
                let mut status_opts = git2::StatusOptions::new();
                status_opts.include_untracked(false);
                if let Ok(statuses) = repo.statuses(Some(&mut status_opts))
                    && !statuses.is_empty()
                {
                    return Err(
                        "Vault has uncommitted changes; sync or commit before approving device enrollment"
                            .into(),
                    );
                }

                let signing_key = engine
                    .effective_signing_key(&repo)
                    .ok_or_else(|| "Approver signing key not available".to_string())?;
                let sign_input =
                    baluard_core::device_manager::build_enroll_sign_input(&cand.payload)
                        .map_err(|e| e.to_string())?;
                let sig = baluard_core::crypto::signature::sign(&signing_key, &sign_input)
                    .map_err(|e| e.to_string())?;
                let approval = baluard_core::device_manager::ApprovalSignature {
                    approver_device_id,
                    signature: sig.to_bytes().to_vec(),
                };

                let pre_head_oid = repo
                    .head()
                    .and_then(|r| r.target().ok_or_else(|| git2::Error::from_str("no head")))
                    .map_err(|e| format!("git head: {e}"))?;
                let devices_path = vault_path.join("meta/devices.json");
                let members_dir = vault_path.join("meta/members");
                let keywrap_rel = format!("meta/keywrap/{}.json", cand.payload.device_id);
                let approval_rel = format!("meta/enrollments/{}.approval", cand.payload.device_id);
                let keywrap_path = vault_path.join(&keywrap_rel);
                let approval_path = vault_path.join(&approval_rel);
                let device_state_path = vault_path.join("meta/device-state.json");
                let seen_nonces_path = vault_path.join("meta/seen-nonces.json");
                let pre_devices = std::fs::read(&devices_path).ok();
                let pre_members: std::collections::HashMap<String, Vec<u8>> =
                    std::fs::read_dir(&members_dir)
                        .ok()
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter_map(|e| {
                            let name = e.file_name().to_string_lossy().into_owned();
                            let bytes = std::fs::read(e.path()).ok()?;
                            Some((name, bytes))
                        })
                        .collect();
                let pre_device_state = std::fs::read(&device_state_path).ok();
                let pre_seen_nonces = std::fs::read(&seen_nonces_path).ok();

                let rollback = || {
                    if let Ok(head_ref) = repo.head()
                        && head_ref.target() != Some(pre_head_oid)
                        && let Ok(commit) = repo.find_commit(pre_head_oid)
                    {
                        let _ = repo.reset(commit.as_object(), git2::ResetType::Soft, None);
                        let _ = repo.reset_default(
                            Some(commit.as_object()),
                            [
                                "meta/devices.json",
                                "meta/members",
                                keywrap_rel.as_str(),
                                approval_rel.as_str(),
                            ],
                        );
                    }
                    match &pre_devices {
                        Some(bytes) => {
                            let _ = std::fs::write(&devices_path, bytes);
                        }
                        None => {
                            let _ = std::fs::remove_file(&devices_path);
                        }
                    }
                    if let Ok(entries) = std::fs::read_dir(&members_dir) {
                        for entry in entries.flatten() {
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if !pre_members.contains_key(&name) {
                                let _ = std::fs::remove_file(entry.path());
                            }
                        }
                    }
                    for (name, bytes) in &pre_members {
                        let _ = std::fs::write(members_dir.join(name), bytes);
                    }
                    let _ = std::fs::remove_file(&keywrap_path);
                    let _ = std::fs::remove_file(&approval_path);
                    match &pre_device_state {
                        Some(bytes) => {
                            let _ = std::fs::write(&device_state_path, bytes);
                        }
                        None => {
                            let _ = std::fs::remove_file(&device_state_path);
                        }
                    }
                    match &pre_seen_nonces {
                        Some(bytes) => {
                            let _ = std::fs::write(&seen_nonces_path, bytes);
                        }
                        None => {
                            let _ = std::fs::remove_file(&seen_nonces_path);
                        }
                    }
                };

                let enroll_res = (|| -> Result<baluard_core::vault::manifest::DeviceEntry, String> {
                    let mut dm = baluard_core::device_manager::DeviceManager::load_from_vault(
                        &vault_path,
                    )
                    .map_err(|e| e.to_string())?;
                    let entry = dm
                        .enroll(&cand.payload, Some(&approval))
                        .map_err(|e| e.to_string())?;
                    dm.save_to_vault().map_err(|e| e.to_string())?;
                    baluard_core::vault::members::bind_to_owner(&vault_path, entry.device_id)
                        .map_err(|e| e.to_string())?;

                    let root_key = baluard_core::keys::RootKey::from_bytes(*root_key_bytes);
                    baluard_core::crypto::device_enroll::write_remote_device_keywrap(
                        &vault_path,
                        entry.device_id,
                        &root_key,
                        &cand.payload.encryption_public_key,
                        cand.payload.hybrid_encryption_public_key.as_deref(),
                    )
                    .map_err(|e| e.to_string())?;

                    let kw_bytes =
                        std::fs::read(&keywrap_path).map_err(|e| format!("read keywrap: {e}"))?;
                    let rk_canary_bytes = std::fs::read(vault_path.join("meta/rk-canary.enc"))
                        .map_err(|e| format!("read rk canary: {e}"))?;
                    let artifact =
                        baluard_core::crypto::device_enroll::build_enroll_approval_artifact(
                            &kek,
                            &vault_id_str,
                            current_epoch,
                            entry.device_id,
                            &kw_bytes,
                            &rk_canary_bytes,
                            &entry,
                        )
                        .map_err(|e| e.to_string())?;
                    if let Some(parent) = approval_path.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("create enrollments dir: {e}"))?;
                    }
                    let art_json =
                        serde_json::to_string_pretty(&artifact).map_err(|e| e.to_string())?;
                    std::fs::write(&approval_path, art_json.as_bytes())
                        .map_err(|e| format!("write approval artifact: {e}"))?;

                    engine
                        .commit_all(&repo, &format!("enroll: {}", entry.device_id))
                        .map_err(|e| e.to_string())?;
                    engine.pull(&repo, "origin").map_err(|e| e.to_string())?;
                    engine.push(&repo, "origin").map_err(|e| e.to_string())?;
                    Ok(entry)
                })();

                let entry = match enroll_res {
                    Ok(entry) => entry,
                    Err(e) => {
                        rollback();
                        return Err(e);
                    }
                };

                if let Err(ack_err) = engine.publish_enroll_ack(
                    &repo,
                    "origin",
                    &cand.req_id,
                    current_epoch,
                    entry.device_id,
                ) {
                    log::warn!(
                        "[enroll] main push succeeded, but enroll.ack publish failed for {}: {}",
                        cand.req_id,
                        ack_err
                    );
                }
                Ok((cand.req_id, entry.device_id.to_string(), entry.name))
            })
            .await;

        drop(write_guard);
        if was_autosync_active {
            self.0.sync().activate_autosync_after_remote().await;
        }
        let (approved_id, enrolled_device_id, enrolled_name) =
            enroll_task_res.map_err(|e| format!("approve enroll task: {e}"))??;

        Ok(serde_json::json!({
            "approved": true,
            "req_id": approved_id,
            "device_id": enrolled_device_id,
            "device_name": enrolled_name,
        })
        .to_string())
    }

    /// Deny a pending persistent device enrollment request (ADR 0120).
    pub async fn deny_enroll(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let req_id = req["req_id"].as_str().ok_or("missing req_id")?.to_string();

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_path = handle.path.clone();
        if baluard_core::vault::space_meta::shape_flipped(&vault_path) {
            return Err("Remote device enrollment is not available for team vaults".into());
        }
        let unlocked = handle.unlocked();
        if !unlocked.holds_root() {
            return Err("Only vault owners can deny enrollment requests".into());
        }
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &vault_path,
                &device_id,
                devkey_seal.as_deref(),
            );
            let repo = engine.open_repo().map_err(|e| e.to_string())?;
            let pending = engine
                .read_enroll_requests(&repo, "origin")
                .map_err(|e| e.to_string())?;
            let target = pending
                .into_iter()
                .find(|r| r.req_id == req_id)
                .ok_or_else(|| "Enrollment request is no longer pending".to_string())?;
            let epoch = target.payload.epoch.unwrap_or(0);
            let ok = engine
                .publish_enroll_deny(&repo, "origin", &req_id, epoch)
                .map_err(|e| e.to_string())?;
            if !ok {
                return Err("Failed to publish denial to message board".into());
            }
            Ok(())
        })
        .await
        .map_err(|e| format!("deny enroll task: {e}"))??;

        Ok(serde_json::json!({ "denied": true }).to_string())
    }

    /// Begin a remote enrollment request from an un-enrolled device (ADR 0120).
    pub async fn begin_remote_enroll(&self, payload: &str) -> Result<String, String> {
        #[derive(serde::Deserialize)]
        struct BeginEnrollReq {
            password: String,
            #[serde(default)]
            device_name: String,
        }
        impl Drop for BeginEnrollReq {
            fn drop(&mut self) {
                self.password.zeroize();
            }
        }
        let mut req: BeginEnrollReq = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let password = zeroize::Zeroizing::new(std::mem::take(&mut req.password));
        let device_name = std::mem::take(&mut req.device_name);
        drop(req);

        let vault_path = self.0.vault_path.clone();
        if baluard_core::vault::space_meta::shape_flipped(&vault_path) {
            return Err("Remote device enrollment is not available for team vaults".into());
        }
        if vault_path.join("meta/device-privkey.json").exists() {
            return Err("This device is already enrolled in this vault".into());
        }

        let (req_id, code, state_entry) = tokio::task::spawn_blocking(move || -> Result<(String, zeroize::Zeroizing<String>, PendingRemoteEnrollState), String> {
            let kek = baluard_core::vault::canary::derive_verified_kek_at(&vault_path, &password)
                .map_err(|e| match e {
                    baluard_core::error::BaluardError::Crypto(
                        baluard_core::error::CryptoError::DecryptFailed(m),
                    ) if m == "master password incorrect" => {
                        "master password incorrect".to_string()
                    }
                    other => other.to_string(),
                })?;

            let vault_id = baluard_core::vault::VaultHandle::vault_id_for_path(&vault_path)
                .map_err(|e| e.to_string())?;
            let dm = baluard_core::device_manager::DeviceManager::load_from_vault(&vault_path)
                .map_err(|e| e.to_string())?;
            let epoch = dm.current_epoch();
            let registry_version = dm.registry().version as u64;

            let (x25519_secret, x25519_public) =
                baluard_core::crypto::hpke_wrap::generate_x25519_keypair();
            let (ed25519_signing, ed25519_verifying) =
                baluard_core::crypto::signature::generate_ed25519_keypair();
            let (hybrid_seed, hybrid_public) =
                baluard_core::crypto::hpke_wrap::generate_hybrid_keypair();

            let mut nonce_bytes = [0u8; 32];
            getrandom::fill(&mut nonce_bytes).map_err(|e| format!("os entropy: {e}"))?;

            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let device_id = uuid::Uuid::new_v4();
            let raw_name = if device_name.trim().is_empty() {
                std::env::var("HOSTNAME")
                    .or_else(|_| std::env::var("COMPUTERNAME"))
                    .or_else(|_| {
                        std::fs::read_to_string("/etc/hostname")
                            .map(|s| s.trim().to_string())
                            .map_err(|_| std::env::VarError::NotPresent)
                    })
                    .unwrap_or_else(|_| "Baluard Device".to_string())
            } else {
                device_name
            };
            let resolved_name =
                baluard_core::crypto::device_enroll::sanitize_device_name(&raw_name);

            let enroll_payload = baluard_core::device_manager::EnrollmentPayload {
                device_id,
                encryption_public_key: hex::encode(x25519_public.to_bytes()),
                signing_public_key: hex::encode(
                    baluard_core::crypto::signature::verifying_key_bytes(&ed25519_verifying),
                ),
                timestamp: now,
                nonce: hex::encode(nonce_bytes),
                name: resolved_name,
                vault_id: Some(vault_id.to_string()),
                epoch: Some(epoch),
                registry_version: Some(registry_version),
                hybrid_encryption_public_key: Some(hex::encode(&hybrid_public)),
                pq_signing_public_key: None,
                sig_algo: 0,
            };

            let code = baluard_core::crypto::standalone_access::generate_code()
                .map_err(|e| e.to_string())?;
            let tag = baluard_core::crypto::device_enroll::compute_enroll_request_tag(
                &kek,
                &code,
                &enroll_payload,
                now,
            )
            .map_err(|e| e.to_string())?;

            let engine = baluard_core::sync::engine::SyncEngine::new(
                &vault_path,
                &device_id.to_string(),
                None,
            )
            .with_signing_key_bytes(&ed25519_signing.to_bytes());
            let repo = engine.open_repo().map_err(|e| e.to_string())?;
            let req_id = engine
                .publish_enroll_request(&repo, "origin", &enroll_payload, &tag, now)
                .map_err(|e| e.to_string())?;

            let state_entry = PendingRemoteEnrollState {
                req_id: req_id.clone(),
                device_id,
                epoch,
                kek,
                x25519_secret_bytes: zeroize::Zeroizing::new(x25519_secret.to_bytes()),
                ed25519_signing_bytes: zeroize::Zeroizing::new(ed25519_signing.to_bytes()),
                hybrid_seed: Some(hybrid_seed),
                started_at: now,
            };
            Ok((req_id, code, state_entry))
        })
        .await
        .map_err(|e| format!("begin remote enroll task: {e}"))??;

        let mut pending = self.0.pending_enroll.lock().await;
        *pending = Some(state_entry);

        Ok(serde_json::json!({
            "req_id": req_id,
            "code": *code,
            "expires_in_secs": 300,
        })
        .to_string())
    }

    /// Poll `main` (and `refs/notes/baluard-msgs` for denial) for remote enrollment completion (ADR 0120).
    pub async fn poll_remote_enroll(&self, _payload: &str) -> Result<String, String> {
        enum PollOutcome {
            Approved(Box<baluard_core::vault::handle::VaultHandle>),
            Denied,
            Pending,
            TransientErr(String),
            TerminalErr(String),
        }

        let mut pending_guard = self.0.pending_enroll.lock().await;
        let Some(state) = pending_guard.as_ref() else {
            return Ok(serde_json::json!({ "status": "idle" }).to_string());
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let age = now.saturating_sub(state.started_at);
        if age > 300 {
            *pending_guard = None;
            return Ok(serde_json::json!({ "status": "expired" }).to_string());
        }

        let vault_path = self.0.vault_path.clone();
        let req_id = state.req_id.clone();
        let device_id = state.device_id;
        let epoch = state.epoch;
        let kek = zeroize::Zeroizing::new(*state.kek);
        let x25519_secret_bytes = zeroize::Zeroizing::new(*state.x25519_secret_bytes);
        let ed25519_signing_bytes = zeroize::Zeroizing::new(*state.ed25519_signing_bytes);
        let hybrid_seed = state
            .hybrid_seed
            .as_ref()
            .map(|s| zeroize::Zeroizing::new(**s));
        let remaining = 300u64.saturating_sub(age);
        drop(pending_guard);

        let outcome = tokio::task::spawn_blocking(move || -> PollOutcome {
            if vault_path.join("meta/device-privkey.json").exists() {
                return PollOutcome::TerminalErr(
                    "This device is already enrolled in this vault".into(),
                );
            }
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &vault_path,
                &device_id.to_string(),
                None,
            )
            .with_signing_key_bytes(&ed25519_signing_bytes);
            let repo = match engine.open_repo() {
                Ok(r) => r,
                Err(e) => return PollOutcome::TransientErr(e.to_string()),
            };
            if let Err(e) = engine.pull(&repo, "origin") {
                return PollOutcome::TransientErr(e.to_string());
            }

            let keywrap_path = vault_path.join(format!("meta/keywrap/{device_id}.json"));
            let approval_path = vault_path.join(format!("meta/enrollments/{device_id}.approval"));
            if keywrap_path.exists() && approval_path.exists() {
                let verified_root_key = (|| -> Result<zeroize::Zeroizing<[u8; 64]>, String> {
                    let vault_id = baluard_core::vault::VaultHandle::vault_id_for_path(&vault_path)
                        .map_err(|e| e.to_string())?;
                    let dm =
                        baluard_core::device_manager::DeviceManager::load_from_vault(&vault_path)
                            .map_err(|e| e.to_string())?;
                    let entry = dm
                        .registry()
                        .devices
                        .get(&device_id)
                        .cloned()
                        .ok_or_else(|| "Device missing from meta/devices.json".to_string())?;

                    let kw_bytes =
                        std::fs::read(&keywrap_path).map_err(|e| format!("read keywrap: {e}"))?;
                    let rk_canary_bytes = std::fs::read(vault_path.join("meta/rk-canary.enc"))
                        .map_err(|e| format!("read rk canary: {e}"))?;
                    let art_bytes =
                        std::fs::read(&approval_path).map_err(|e| format!("read approval: {e}"))?;
                    let artifact: baluard_core::crypto::device_enroll::EnrollApprovalArtifact =
                        serde_json::from_slice(&art_bytes)
                            .map_err(|e| format!("parse approval artifact: {e}"))?;

                    let mac_ok =
                        baluard_core::crypto::device_enroll::verify_enroll_approval_artifact(
                            &kek,
                            &artifact,
                            &vault_id.to_string(),
                            epoch,
                            device_id,
                            &kw_bytes,
                            &rk_canary_bytes,
                            &entry,
                        )
                        .map_err(|e| e.to_string())?;
                    if !mac_ok {
                        return Err("Enrollment verification failed: approval MAC mismatch".into());
                    }

                    let root_key = baluard_core::crypto::device_enroll::unwrap_device_keywrap(
                        &kw_bytes,
                        &x25519_secret_bytes,
                        hybrid_seed.as_deref().map(|s| s.as_slice()),
                    )
                    .map_err(|e| format!("unwrap root key: {e}"))?;
                    baluard_core::vault::canary::verify_rk_canary(&root_key, &rk_canary_bytes)
                        .map_err(|_| "Root key canary verification failed".to_string())?;
                    Ok(zeroize::Zeroizing::new(*root_key.as_bytes()))
                })();

                match verified_root_key {
                    Ok(_root_key) => {
                        let devkey_seal =
                            match baluard_core::crypto::hkdf_derive::derive_devkey_seal_key(&kek) {
                                Ok(s) => s,
                                Err(e) => return PollOutcome::TerminalErr(e.to_string()),
                            };
                        #[derive(serde::Serialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
                        struct DevicePrivkeyDisk {
                            device_id: String,
                            x25519_private: String,
                            ed25519_private: String,
                            #[serde(skip_serializing_if = "Option::is_none")]
                            hybrid_private: Option<String>,
                        }
                        let privkey_data = DevicePrivkeyDisk {
                            device_id: device_id.to_string(),
                            x25519_private: hex::encode(*x25519_secret_bytes),
                            ed25519_private: hex::encode(*ed25519_signing_bytes),
                            hybrid_private: hybrid_seed.as_ref().map(|h| hex::encode(**h)),
                        };
                        let privkey_json = match serde_json::to_string_pretty(&privkey_data) {
                            Ok(s) => zeroize::Zeroizing::new(s),
                            Err(e) => return PollOutcome::TerminalErr(e.to_string()),
                        };
                        let privkey_path = vault_path.join("meta/device-privkey.json");
                        if let Err(e) = baluard_core::vault::device_privkey::seal_file(
                            &privkey_path,
                            &privkey_json,
                            &devkey_seal,
                            Some(device_id),
                        ) {
                            return PollOutcome::TerminalErr(format!("seal privkey: {e}"));
                        }
                        let mut handle =
                            match baluard_core::vault::handle::VaultHandle::open(&vault_path) {
                                Ok(h) => h,
                                Err(e) => {
                                    let _ = std::fs::remove_file(&privkey_path);
                                    return PollOutcome::TerminalErr(format!(
                                        "open enrolled vault: {e}"
                                    ));
                                }
                            };
                        if let Err(e) = handle.unlock_with_kek(&kek) {
                            let _ = std::fs::remove_file(&privkey_path);
                            return PollOutcome::TerminalErr(format!("unlock enrolled vault: {e}"));
                        }
                        return PollOutcome::Approved(Box::new(handle));
                    }
                    Err(e) => {
                        // Do not abort enrollment on unverifiable or planted artifacts;
                        // ignore until the board denies or the request expires.
                        log::warn!("[enroll] ignoring unverifiable enrollment artifact: {e}");
                    }
                }
            }

            match engine.check_enroll_board_status(&repo, "origin", &req_id) {
                Ok(Some(false)) => PollOutcome::Denied,
                Ok(_) => PollOutcome::Pending,
                Err(e) => PollOutcome::TransientErr(e.to_string()),
            }
        })
        .await
        .map_err(|e| format!("poll remote enroll task: {e}"))?;

        match outcome {
            PollOutcome::Approved(handle) => {
                *self.0.pending_enroll.lock().await = None;
                self.0
                    .finish_unlock(*handle)
                    .await
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({
                    "status": "approved",
                    "device_id": device_id.to_string(),
                    "unlocked": true,
                })
                .to_string())
            }
            PollOutcome::Denied => {
                *self.0.pending_enroll.lock().await = None;
                Ok(serde_json::json!({ "status": "denied" }).to_string())
            }
            PollOutcome::Pending => Ok(serde_json::json!({
                "status": "pending",
                "expires_in_secs": remaining,
            })
            .to_string()),
            PollOutcome::TransientErr(e) => {
                log::debug!(
                    "[enroll] transient poll_remote_enroll error; keeping pending state: {e}"
                );
                Ok(serde_json::json!({
                    "status": "pending",
                    "expires_in_secs": remaining,
                })
                .to_string())
            }
            PollOutcome::TerminalErr(e) => {
                *self.0.pending_enroll.lock().await = None;
                Err(e)
            }
        }
    }

    /// Cancel an in-flight remote enrollment request and zeroize held secrets (ADR 0120).
    pub async fn cancel_remote_enroll(&self, _payload: &str) -> Result<String, String> {
        *self.0.pending_enroll.lock().await = None;
        Ok(serde_json::json!({ "cancelled": true }).to_string())
    }

    /// Classify the shared attachments line for this device: does it
    /// still carry the tip this device last accepted, and does the
    /// current tip belong to this vault? Works on a locked vault — the
    /// classification needs no keys, only the repository.
    pub async fn attach_status(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        let ack = Self::read_line_ack(vault_id);
        let ack_was_none = ack.is_none();
        drop(guard);

        let status = tokio::task::spawn_blocking(
            move || -> Result<
                baluard_core::sync::attachments::LineStatus,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.attachment_line_status(
                    &repo,
                    "origin",
                    ack.as_deref(),
                )
            },
        )
        .await
        .map_err(|e| format!("attachment status task: {e}"))?
        .map_err(|e| e.to_string())?;

        // First contact: adopt the current tip as this device's
        // baseline, otherwise a later compaction is undetectable
        // (rewritten needs an ack to compare against).
        if ack_was_none
            && !status.foreign
            && let Some(tip) = &status.tip
        {
            Self::write_line_ack(vault_id, tip)?;
        }
        // Mirror the ack into the sync cycle so mid-session compactions
        // are caught at the next cycle, not only at the next poll.
        let ack_path = Self::line_ack_path(vault_id);
        self.0
            .autosync
            .set_line_ack_context(Some(ack_path), Self::read_line_ack(vault_id))
            .await;
        // Arm the write lock while a rewrite is unresolved: entries go
        // read-only and sync cycles drop their push leg, so the stale
        // local blob copies cannot republish and undo the cleanup.
        self.0
            .autosync
            .set_line_rewrite_pending(status.rewritten && !status.foreign)
            .await;

        Ok(serde_json::json!({
            "tip": status.tip,
            "rewritten": status.rewritten,
            "foreign": status.foreign,
            "rewrite_signed": status.rewrite_signed,
            "compaction": status.compaction,
        })
        .to_string())
    }

    /// Accept the current attachments line as this device's baseline,
    /// clearing the cleanup notice. The tip is validated against the
    /// freshly fetched remote before it is recorded, so a stale Accept
    /// (the line moved again while the user was reading) is refused
    /// instead of silently pinning yesterday's state.
    pub async fn attach_ack(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let tip = req["tip"].as_str().ok_or("missing tip")?.to_string();
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);

        let current = tokio::task::spawn_blocking({
            let _tip = tip.clone();
            move || -> Result<
                baluard_core::sync::attachments::LineStatus,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.attachment_line_status(&repo, "origin", None)
            }
        })
        .await
        .map_err(|e| format!("attachment ack task: {e}"))?
        .map_err(|e| e.to_string())?;
        let Some(current_tip) = current.tip else {
            return Err("The attachment storage has no shared copy to accept yet".into());
        };
        if current_tip != tip {
            return Err(
                "The attachment storage changed again while you were reviewing. Check once more."
                    .into(),
            );
        }
        Self::write_line_ack(vault_id, &current_tip)?;
        Ok(serde_json::json!({ "acknowledged": true }).to_string())
    }

    /// The guided resolution for a pending line rewrite: pull the
    /// rewritten history, remove this device's stale local copies of
    /// the reclaimed envelopes (a later sync would republish them and
    /// undo the cleanup for every device), acknowledge the new tip, and
    /// release the write lock. Entries are untouched; only side-channel
    /// file copies whose content hash no longer appears on the line are
    /// removed.
    pub async fn attach_resolve(&self, _payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let vault_id = handle.vault_id;
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        drop(guard);
        let device_id_for_task = device_id.clone();

        // Everything this device still references locally survives the
        // discard: after the pull below, an entry's blob file can be
        // absent from the line (uploaded but not yet pushed) while the
        // entry itself is live — deleting it would destroy the only
        // copy. Same enumeration contract as compaction.
        // Resolve-side keep set: unlike compaction this must never
        // hard-fail. An entry this device cannot decrypt contributes its
        // whole attachments directory as protected (its pins are
        // unknowable here); a missing legacy file protects nothing
        // because the committed blob still rides main.
        let (keep_pins, protected_ids) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened")?;
            let mut ids = handle
                .ciphers()
                .list_cipher_ids()
                .map_err(|e| e.to_string())?;
            ids.extend(
                handle
                    .ciphers()
                    .list_trash_ids()
                    .map_err(|e| e.to_string())?,
            );
            let mut keep = std::collections::HashSet::new();
            let mut protected = std::collections::HashSet::new();
            for id in ids {
                match handle.ciphers().get_cipher(id) {
                    Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => {
                        for a in &c.attachments {
                            if !a.blob_sha256.is_empty() {
                                keep.insert(a.blob_sha256.clone());
                                continue;
                            }
                            // Legacy pre-pin blob: protect it by content
                            // hash when the file is local; when it is
                            // missing there is nothing local to lose.
                            let f = vault_path
                                .join("entries")
                                .join(c.id.to_string())
                                .join("attachments")
                                .join(format!("{}.enc", a.id));
                            if f.exists() {
                                match std::fs::read(&f) {
                                    Ok(bytes) => {
                                        keep.insert(baluard_core::vault::attachment::blob_sha256(
                                            &bytes,
                                        ));
                                    }
                                    Err(_) => {
                                        protected.insert(c.id);
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        protected.insert(id);
                    }
                }
            }
            (keep, protected)
        };

        // Serialize against autosync git work: the pull's force checkout
        // must not race a debounce push (review R).
        let lock = self.0.autosync.cycle_lock_owned().await;
        let enroll_vk = self.0.autosync.enroll_verify_key_snapshot().await;
        let op = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(
                move || -> Result<
                    (u32, String),
                    (String, Vec<baluard_core::sync::engine::PendingConflictState>),
                > {
                    let _cycle = lock;
                    // Mature pull path: pause on conflict, index invalidation,
                    // enrollment-proof admission.
                    let (report, facts) = crate::autosync::run_pull_only_with_pending(
                        &vault_path,
                        &device_id_for_task,
                        devkey_seal.as_deref(),
                        enroll_vk,
                        true,
                    )
                    .map_err(|e| (e.to_string(), Vec::new()))?;
                    if report == crate::autosync::PullReport::Paused {
                        return Err((
                            "Sync paused: resolve the conflict first.".to_string(),
                            facts.pending_conflicts,
                        ));
                    }
                    if report == crate::autosync::PullReport::AccessDenied {
                        return Err((
                            "The remote refused this device's credentials; check the account and try again."
                                .to_string(),
                            Vec::new(),
                        ));
                    }
                    if report == crate::autosync::PullReport::Offline {
                        return Err((
                            "Baluard could not reach the server. Check the connection and try again."
                                .to_string(),
                            Vec::new(),
                        ));
                    }
                    let engine = baluard_core::sync::engine::SyncEngine::new(
                        &vault_path,
                        &device_id_for_task,
                        devkey_seal.as_deref(),
                    );
                    let repo = engine.open_repo().map_err(|e| (e.to_string(), Vec::new()))?;
                    let status = engine
                        .attachment_line_status(&repo, "origin", None)
                        .map_err(|e| (e.to_string(), Vec::new()))?;
                    if status.foreign {
                        return Err((
                            "The shared storage belongs to a different vault; sync once and try again."
                                .to_string(),
                            Vec::new(),
                        ));
                    }
                    let tip = status.tip.clone().ok_or_else(|| {
                        (
                            "The shared storage line vanished; sync and try again.".to_string(),
                            Vec::new(),
                        )
                    })?;
                    let removed = engine
                        .discard_stale_line_blobs(&repo, "origin", &keep_pins, &protected_ids)
                        .map_err(|e| (e.to_string(), Vec::new()))?;
                    Ok((removed, tip))
                },
            ),
        )
        .await
        .map_err(|_| "Getting the updates timed out; try again.".to_string())?
        .map_err(|e| format!("attachment resolve task: {e}"))?;
        let (removed, tip) = match op {
            Ok(v) => v,
            Err((msg, pending)) => {
                if !pending.is_empty() {
                    self.0.autosync.pause_for_conflicts(pending).await;
                }
                return Err(msg);
            }
        };

        Self::write_line_ack(vault_id, &tip)?;
        self.0
            .autosync
            .set_line_ack_context(Some(Self::line_ack_path(vault_id)), Some(tip.clone()))
            .await;
        self.0.autosync.set_line_rewrite_pending(false).await;
        // The gate held pushes while pending; stranded local edits (and
        // keep-local merges from the pull) push now.
        self.0.autosync.nudge(device_id).await;

        Ok(serde_json::json!({ "discarded": removed }).to_string())
    }

    /// Compact the vault's off-main attachments line, reclaiming the
    /// encrypted blobs no cipher references anymore. The keep set must
    /// cover every main-HEAD reference, so every cipher (live, trashed,
    /// and archived) must be readable here — on shared vaults this is an
    /// owner/admin action, and it refuses rather than guess. Payload is
    /// ignored; the route exists for symmetry with the attachment family.
    pub async fn attach_compact(&self, _payload: &str) -> Result<String, String> {
        // A rewrite is already pending; compaction now would race the
        // guided resolution.
        self.0.autosync.ensure_line_synced().await?;
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        let mut ids = handle
            .ciphers()
            .list_cipher_ids()
            .map_err(|e| e.to_string())?;
        ids.extend(
            handle
                .ciphers()
                .list_trash_ids()
                .map_err(|e| e.to_string())?,
        );
        let vault_path = handle.path.clone();
        let device_id = handle.device_id.to_string();
        let devkey_seal = handle.devkey_seal();
        let mut decrypted: Vec<(
            uuid::Uuid,
            Vec<baluard_core::vault::attachment::AttachmentMeta>,
        )> = Vec::with_capacity(ids.len());
        for id in ids {
            match handle.ciphers().get_cipher(id) {
                Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => {
                    decrypted.push((c.id, c.attachments.clone()));
                }
                _ => {
                    return Err(
                        "Compaction needs every entry readable on this device; sync and unlock fully, or compact from a device that can read the whole vault"
                            .into(),
                    );
                }
            }
        }
        drop(guard);
        let keep = compact_keep_pins(&decrypted, &vault_path)?;

        let report = tokio::task::spawn_blocking(
            move || -> Result<
                baluard_core::sync::attachments::CompactionReport,
                baluard_core::error::BaluardError,
            > {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                );
                let repo = engine.open_repo()?;
                engine.compact_attachment_line(&repo, "origin", &keep)
            },
        )
        .await
        .map_err(|e| format!("attachment compaction task: {e}"))?
        .map_err(|e| e.to_string())?;

        Ok(serde_json::json!({
            "reclaimed": report.reclaimed,
            "reclaimed_bytes": report.reclaimed_bytes,
            "kept": report.kept,
        })
        .to_string())
    }

    /// Get password health report.
    pub async fn health_report(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        let metas = handle
            .ciphers()
            .list_cipher_meta_full()
            .map_err(|e| format!("{e}"))?;
        let mut ciphers = Vec::new();
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => ciphers.push(*c),
                _ => continue,
            }
        }

        let report = baluard_core::health::analyze(&ciphers);
        serde_json::to_string(&report).map_err(|e| format!("{e}"))
    }

    /// Return device fleet activity data.
    /// Reads encrypted activity.enc and cross-references with the device registry.
    pub async fn device_activity(&self) -> Result<String, String> {
        // Guard scope holds only the cheap reads: the history walk below is
        // synchronous git IO plus signature verifies and must not pin the
        // read lock or the executor thread (spawn_blocking, matching the
        // sync-path precedent).
        let (index, registry, names, vault_path, self_device_id, pq_fleet, can_complete_upgrade) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked".into());
            }
            let index = handle.load_activity_enc().map_err(|e| format!("{e}"))?;
            let registry = handle.device_manager.registry().clone();
            let names = handle.device_display_names();
            let pq_fleet = handle.keys().pq_fleet_status().ok();
            let can_complete_upgrade = handle.unlocked().holds_root();
            (
                index,
                registry,
                names,
                self.0.vault_path.clone(),
                handle.device_id.to_string(),
                pq_fleet,
                can_complete_upgrade,
            )
        };
        let needs_pq_update = |entry: &baluard_core::vault::manifest::DeviceEntry| -> bool {
            entry
                .hybrid_encryption_public_key
                .as_deref()
                .and_then(baluard_core::vault::pq_ratchet::decode_hybrid_pubkey_hex)
                .is_none()
        };

        // C5: device names live in the encrypted settings map after the
        // unlock migration strips them from meta/devices.json; the registry
        // entry name is the pre-migration fallback only.
        let resolve_name = |uuid_str: &str, fallback: &str| -> String {
            names
                .get(uuid_str)
                .filter(|n| !n.is_empty())
                .cloned()
                .unwrap_or_else(|| fallback.to_string())
        };

        // The activity index is gitignored local-only state that only ever
        // records THIS device, so cross-device rows are derived from the
        // synced history instead (SyncEngine::fleet_activity_from_history).
        // Index rows remain as fallback (pre-enrollment vaults, commits
        // older than the attribution bound).
        // Enrolled vaults never surface devices that are no longer on the
        // roster, even when a stale local index row survives.
        let enrolled = !registry.devices.is_empty();
        let mut rows: std::collections::BTreeMap<String, serde_json::Value> =
            std::collections::BTreeMap::new();
        for (uuid_str, entry) in &index.devices {
            let uuid: uuid::Uuid = match uuid_str.parse() {
                Ok(u) => u,
                Err(_) => continue,
            };
            if enrolled && !registry.devices.contains_key(&uuid) {
                continue;
            }
            let (name, device_needs_update) = registry
                .devices
                .get(&uuid)
                .map(|d| (resolve_name(uuid_str, &d.name), needs_pq_update(d)))
                .unwrap_or_else(|| ("Unknown".into(), false));
            rows.insert(
                uuid_str.clone(),
                serde_json::json!({
                    "id": uuid_str,
                    "name": name,
                    "last_push": entry.last_push,
                    "last_commit": entry.last_commit,
                    "epoch": entry.epoch,
                    "needs_pq_update": device_needs_update,
                }),
            );
        }

        if enrolled {
            let derived = tokio::task::spawn_blocking(move || {
                baluard_core::sync::engine::SyncEngine::fleet_activity_from_history(
                    &vault_path,
                    500,
                )
            })
            .await;
            if let Ok(Ok(Some(fleet))) = derived {
                for (device_id, oid, when) in fleet {
                    let uuid: uuid::Uuid = match device_id.parse() {
                        Ok(u) => u,
                        Err(_) => continue,
                    };
                    // History carries commits from devices since revoked
                    // off the roster; the fleet shows the current roster only.
                    let Some(entry) = registry.devices.get(&uuid) else {
                        continue;
                    };
                    rows.insert(
                        device_id.clone(),
                        serde_json::json!({
                            "id": device_id,
                            "name": resolve_name(&device_id, &entry.name),
                            "last_push": when,
                            "last_commit": oid.to_string(),
                            "epoch": entry.last_seen_epoch,
                            "needs_pq_update": needs_pq_update(entry),
                        }),
                    );
                }
            }
            // Enrolled devices with no attributable commit sync as "never"
            // so the fleet is a full roster inventory — this must run even
            // when the history walk yields nothing (no repo, walk error),
            // or a local-only enrolled device would vanish from the panel.
            for (id, entry) in &registry.devices {
                let key = id.to_string();
                rows.entry(key.clone()).or_insert_with(|| {
                    serde_json::json!({
                        "id": key,
                        "name": resolve_name(&key, &entry.name),
                        "last_push": serde_json::Value::Null,
                        "last_commit": serde_json::Value::Null,
                        "epoch": entry.last_seen_epoch,
                        "needs_pq_update": needs_pq_update(entry),
                    })
                });
            }
        }

        let devices: Vec<serde_json::Value> = rows.into_values().collect();

        serde_json::to_string(&serde_json::json!({
            "devices": devices,
            "self_device_id": self_device_id,
            "pq_fleet": pq_fleet,
            "can_complete_upgrade": can_complete_upgrade,
        }))
        .map_err(|e| format!("{e}"))
    }

    /// Return post-upgrade compatibility status across all enrolled devices.
    pub async fn pq_status(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }
        let status = handle
            .keys()
            .pq_fleet_status()
            .map_err(|e| format!("security status failed: {e}"))?;
        let mut val = serde_json::to_value(&status).map_err(|e| format!("{e}"))?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "can_complete_upgrade".into(),
                serde_json::Value::Bool(handle.unlocked().holds_root()),
            );
        }
        serde_json::to_string(&val).map_err(|e| format!("{e}"))
    }

    /// Complete the v4 security upgrade: optionally exclude outdated devices
    /// that lack hybrid protection, rotate vault keys, and enforce the minimum
    /// client version floor so unpatched devices cannot rejoin.
    pub async fn pq_rotate_epoch(&self, exclude_classic_devices: bool) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }
        let self_device_id = handle.device_id.to_string();
        let report = handle
            .keys_mut()
            .rotate_pq_epoch(exclude_classic_devices)
            .map_err(|e| format!("{e}"))?;
        for excluded_id in &report.excluded_device_ids {
            if let Err(e) = baluard_core::device_manager::DeviceActivityIndex::remove_device(
                &self.0.vault_path,
                excluded_id,
            ) {
                log::warn!("failed to clean activity index for {excluded_id}: {e}");
            }
        }
        let enroll_vk = handle.enroll_verify_key();
        drop(guard);
        self.0.autosync.refresh_enroll_vk(enroll_vk).await;
        #[cfg(feature = "p2p")]
        self.refresh_p2p_roster_from_map().await;
        self.0.autosync.nudge(self_device_id).await;
        serde_json::to_string(&report).map_err(|e| format!("{e}"))
    }

    /// Revoke a device by UUID. Removes it from the registry and rotates keys.
    /// Only works for the current (self) device initiating the revoke.
    /// Family-spaces section 8, the stolen-device journey in one
    /// op: tombstone the member with a fresh successor (their invite
    /// code returns exactly once), optionally revoke-and-rekey the
    /// stolen device (Root Key rotation, cipher re-encryption, kit
    /// rewrap, D78 verifier refresh), then rotate every collection the
    /// member could open so keys the thief extracted die with the old
    /// epoch. The successor keeps the member's minor flag; re-grants
    /// ride the replacement invite's embedded template.
    pub async fn members_replace_device(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id: uuid::Uuid = v["member_id"]
            .as_str()
            .and_then(|s| uuid::Uuid::parse_str(s).ok())
            .ok_or("invalid or missing 'member_id'")?;
        let revoke_device = v
            .get("revoke_device")
            .and_then(|r| r.as_bool())
            .unwrap_or(true);

        // Pre-flight under a read lock: the member must be live and
        // not the actor; capture the openable set BEFORE anything dies.
        let (grants_to_restore, had_kit, vault_id) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let row = baluard_core::vault::members::member_file_by_id(&handle.path, member_id)
                .ok_or_else(|| format!("no member row {member_id}"))?;
            if row.removed.is_some() || row.reset.is_some() {
                return Err("that member row is already gone".into());
            }
            if baluard_core::vault::members::member_id_for_device(&handle.path, handle.device_id)
                == Some(member_id)
            {
                return Err("resetting your own member row would lock you out".into());
            }
            (
                crate::domains::spaces::SpacesHandle::replacement_grants_for_member(
                    handle, member_id,
                )?,
                baluard_core::vault::recovery_kit::kit_exists(&handle.path).unwrap_or(false),
                handle.vault_id,
            )
        };

        // Reset: tombstone + successor + replacement invite code. The
        // invite embeds the captured grants so the rejoining child
        // keeps Shared and their own collections (a reset successor
        // starts with zero grants otherwise).
        let replacement = baluard_core::vault::templates::EmbeddedTemplate {
            name: "Replacement device (restored grants)".to_string(),
            grants: grants_to_restore
                .iter()
                .map(
                    |(cid, access)| baluard_core::vault::templates::TemplateGrant {
                        collection_id: *cid,
                        access: *access,
                        expires_in_days: None,
                    },
                )
                .collect(),
        };
        let (successor, invite_code) = {
            let mut guard = self.0.inner.write().await;
            let handle = guard.as_mut().ok_or("Vault is locked")?;
            handle
                .spaces_mut()
                .member_reset(member_id, Some(replacement))
                .map_err(|e| e.to_string())?
        };

        // Optional revoke-and-rekey of the stolen device. Best-effort:
        // if the device is already gone the reset struck it; report.
        let mut revoke_error = None;
        if revoke_device {
            // The member's bound devices (bindings stay on disk and
            // inert after a reset, so the walk still finds them).
            let devices_dir = {
                let guard = self.0.inner.read().await;
                let handle = guard.as_ref().ok_or("Vault is locked")?;
                handle
                    .path
                    .join(baluard_core::vault::members::MEMBERS_DIR)
                    .join(member_id.to_string())
                    .join("devices")
            };
            let stolen: Vec<uuid::Uuid> = std::fs::read_dir(&devices_dir)
                .map(|entries| {
                    entries
                        .flatten()
                        .filter_map(|e| {
                            // Binding files are <device_id>.json.
                            let name = e.file_name();
                            uuid::Uuid::parse_str(name.to_string_lossy().strip_suffix(".json")?)
                                .ok()
                        })
                        .collect()
                })
                .unwrap_or_default();
            for device_id in stolen {
                let mut guard = self.0.inner.write().await;
                let handle = guard.as_mut().ok_or("Vault is locked")?;
                if device_id == handle.device_id {
                    continue;
                }
                if let Err(e) = handle.keys_mut().revoke_device_and_rekey(device_id) {
                    // Keep revoking the rest: stopping at the first
                    // failure would leave later stolen devices live.
                    revoke_error = Some(match revoke_error.take() {
                        Some(prev) => format!("{prev}; {device_id}: {e}"),
                        None => format!("{device_id}: {e}"),
                    });
                }
            }
        }

        // Rotate the captured collections under the (possibly new)
        // epoch, pruning the old member's grant rows and wraps. The
        // successor re-grants ride the replacement invite; the rotation
        // kills keys the thief may hold in memory.
        let mut rotation_failed: Vec<String> = Vec::new();
        {
            let mut guard = self.0.inner.write().await;
            let handle = guard.as_mut().ok_or("Vault is locked")?;
            if handle.is_unlocked() {
                for (cid, _access) in &grants_to_restore {
                    if let Err(e) = handle
                        .spaces_mut()
                        .collection_rotate_key(*cid, Some(member_id))
                    {
                        rotation_failed.push(format!("{cid}: {e}"));
                    }
                }
            } else {
                // Locked handle: nothing rotated. Reporting these as done
                // would hide keys the thief may still hold.
                for (cid, _access) in &grants_to_restore {
                    rotation_failed.push(format!("{cid}: vault locked, rotation skipped"));
                }
            }
        }

        let report = serde_json::json!({
            "successor": successor.to_string(),
            "invite_code": invite_code,
            "collections_rotated": grants_to_restore.len() - rotation_failed.len(),
            "rotation_failed": rotation_failed,
            "revoke_error": revoke_error,
            // Informational: a theft does not compromise the kit
            // phrase (it never rode the stolen device), and the
            // revoke-and-rekey leg rewraps the kit file to the new
            // Root Key without it.
            "kit_present": had_kit,
            "vault_id": vault_id.to_string(),
        });
        Ok(report.to_string())
    }

    pub async fn device_revoke(&self, device_id_str: &str) -> Result<String, String> {
        let device_id: uuid::Uuid = device_id_str.parse().map_err(|_| "Invalid UUID")?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        if device_id == handle.device_id {
            return Err("Cannot revoke the current device".into());
        }

        if !handle.registry.devices.contains_key(&device_id) {
            return Err(format!("Device {device_id} not found in registry"));
        }

        // Revoke + rekey: rotates root key, re-encrypts ciphers, writes keywrap
        let result = handle
            .keys_mut()
            .revoke_device_and_rekey(device_id)
            .map_err(|e| format!("Revocation failed: {e}"))?;

        // Clean activity index
        if let Err(e) = baluard_core::device_manager::DeviceActivityIndex::remove_device(
            &self.0.vault_path,
            &device_id,
        ) {
            log::warn!("failed to clean activity index: {e}");
        }

        let json = serde_json::json!({
            "revoked_device": result.revoked_device_id.to_string(),
            "revoked_name": result.revoked_name,
            "new_epoch": result.new_epoch,
        });
        // D78: rekey bumped the Root Key epoch — refresh the autosync
        // coordinator's cached enrollment-proof verifier so background
        // pulls accept new-epoch proofs.
        let enroll_vk = handle.enroll_verify_key();
        drop(guard);
        self.0.autosync.refresh_enroll_vk(enroll_vk).await;
        // The revoked device's NodeId must leave the encrypted map with
        // the roster delta; peers close its streams on the refresh.
        #[cfg(feature = "p2p")]
        {
            let g = self.0.inner.read().await;
            if let Some(handle) = g.as_ref()
                && handle.is_unlocked()
                && let Err(e) = handle.remove_p2p_node_id(&device_id.to_string())
            {
                log::warn!("[devices] p2p node id removal: {e}");
            }
        }
        #[cfg(feature = "p2p")]
        self.refresh_p2p_roster_from_map().await;
        Ok(json.to_string())
    }

    /// Roster refresh from the encrypted NodeId map (shared by
    /// enrollment and revocation paths).
    #[cfg(feature = "p2p")]
    async fn refresh_p2p_roster_from_map(&self) {
        let g = self.0.inner.read().await;
        let Some(handle) = g.as_ref() else {
            return;
        };
        if !handle.is_unlocked() {
            return;
        }
        let meta_ikm = handle.unlocked().meta_ikm();
        let own = handle.device_id.to_string();
        let seal = handle.devkey_seal();
        drop(g);
        if let Ok(map) = crate::p2p::decrypt_p2p_node_ids(&meta_ikm, &self.0.vault_path) {
            let ids = crate::p2p::peer_node_ids_from_map(&map, &own);
            self.0.p2p.update_peer_node_ids(ids).await;
            // The revoke path just changed the map: push fresh material so
            // the supervisor's next dial pass uses the current key and
            // roster with a live seal (review N3).
            self.0
                .p2p
                .set_material(Some(crate::p2p::P2pMaterial {
                    devkey_seal: seal.as_deref().copied(),
                    meta_ikm,
                    device_id: own,
                }))
                .await;
        }
    }

    /// List enrolled devices.
    pub async fn list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;

        // C5: names come from the encrypted settings map (fold-and-strip
        // migration on unlock); the registry file is the pre-migration
        // fallback for entries not yet folded.
        let names = handle.device_display_names();
        let pq_fleet = handle.keys().pq_fleet_status().ok();
        let devices: Vec<serde_json::Value> = handle.registry.devices.values().map(|entry| {
            let name = names
                .get(&entry.device_id.to_string())
                .cloned()
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| entry.name.clone());
            let needs_pq_update = entry
                .hybrid_encryption_public_key
                .as_deref()
                .and_then(baluard_core::vault::pq_ratchet::decode_hybrid_pubkey_hex)
                .is_none();
            serde_json::json!({
                "name": name,
                "device_id": entry.device_id,
                "encryption_key": format!("{}...{}",
                    entry.encryption_public_key.get(..8).unwrap_or(&entry.encryption_public_key),
                    entry.encryption_public_key.get(56..).unwrap_or("")),
                "signing_key": format!("{}...{}",
                    entry.signing_public_key.get(..8).unwrap_or(&entry.signing_public_key),
                    entry.signing_public_key.get(56..).unwrap_or("")),
                "enrolled_at": entry.enrolled_at,
                "needs_pq_update": needs_pq_update,
            })
        }).collect();

        let json = serde_json::json!({
            "devices": devices,
            "total": handle.registry.count(),
            "pq_fleet": pq_fleet,
        });
        Ok(json.to_string())
    }

    /// Enroll this device into an existing vault using the recovery phrase.
    /// Non-destructive: existing devices remain in the registry.
    /// Requires the vault's `enrollment_policy` to be `Personal`.
    pub async fn enroll_with_recovery_phrase(
        &self,
        phrase: &str,
        master_password: &str,
    ) -> Result<String, String> {
        use baluard_core::device_manager::{DeviceManager, EnrollmentPayload};

        // Validate phrase shape
        let word_count = phrase.split_whitespace().count();
        if word_count != 24 {
            return Err(format!(
                "recovery phrase must be 24 words, got {word_count}"
            ));
        }

        // A fresh clone is locked by definition ("device private key not
        // found" until enrolled), so enrollment MUST NOT require an open
        // handle. The vault path comes from this vault's state; core reads
        // the real policy from settings.enc under the phrase-recovered
        // root key. The read guard stays across the disk phase so a
        // concurrent lock/unlock cannot interleave with the registry
        // writes; it drops before the F3 write-lock update below.
        let vault_path = self.0.vault_path.clone();
        let state_guard = self.0.inner.read().await;

        // Prove the master password BEFORE any enrollment write (the same
        // ghost-device guard as the providers join flow): a mistyped
        // password must not mint roster entries or key files. The verified
        // KEK also seals the fresh device key at birth below — the creation
        // flow seals, so enroll must not leave a plaintext window between
        // enroll and the next unlock.
        let kdf_json = std::fs::read_to_string(vault_path.join("meta/kdf-params.json"))
            .map_err(|e| format!("reading kdf params: {e}"))?;
        let kdf_params = baluard_core::crypto::kdf::parse_kdf_params(&kdf_json)
            .map_err(|e| format!("kdf params: {e}"))?;
        let kek = baluard_core::crypto::kdf::derive_kek(master_password, &kdf_params)
            .map_err(|e| format!("kdf: {e}"))?;
        let session_key = baluard_core::crypto::hkdf_derive::derive_session_key(&kek)
            .map_err(|e| format!("kdf: {e}"))?;
        let devkey_seal = baluard_core::crypto::hkdf_derive::derive_devkey_seal_key(&kek)
            .map_err(|e| format!("kdf: {e}"))?;
        let canary = std::fs::read(vault_path.join("meta/kek-canary.enc"))
            .map_err(|e| format!("reading kek canary: {e}"))?;
        baluard_core::vault::canary::verify_kek_canary(&session_key, &canary)
            .map_err(|_| "master password incorrect".to_string())?;
        drop(session_key);

        // Build EnrollmentPayload for this device
        let (x25519_secret, x25519_public) =
            baluard_core::crypto::hpke_wrap::generate_x25519_keypair();
        let (ed25519_signing, ed25519_verifying) =
            baluard_core::crypto::signature::generate_ed25519_keypair();
        let (hybrid_seed, hybrid_public) =
            baluard_core::crypto::hpke_wrap::generate_hybrid_keypair();

        let mut nonce_bytes = [0u8; 32];
        getrandom::fill(&mut nonce_bytes).expect("os entropy");

        let payload = EnrollmentPayload {
            device_id: uuid::Uuid::new_v4(),
            encryption_public_key: hex::encode(x25519_public.to_bytes()),
            signing_public_key: hex::encode(baluard_core::crypto::signature::verifying_key_bytes(
                &ed25519_verifying,
            )),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            nonce: hex::encode(nonce_bytes),
            name: std::env::var("HOSTNAME")
                .or_else(|_| std::env::var("COMPUTERNAME"))
                .unwrap_or_else(|_| "Daemon Device".to_string()),
            vault_id: None,
            epoch: None,
            registry_version: None,
            hybrid_encryption_public_key: Some(hex::encode(&hybrid_public)),
            pq_signing_public_key: None,
            sig_algo: 0,
        };

        // Open DeviceManager and call enroll_with_recovery_phrase.
        // Peer review fix: pass the caller's private keys (owned) — whose
        // public halves are in the payload. The method enrolls those public
        // keys, encrypts the keywrap to the X25519 public key, and returns
        // the private keys for the caller to persist.
        let mut dm = DeviceManager::load_from_vault(&vault_path)
            .map_err(|e| format!("load device manager: {e}"))?;
        let result = dm
            .enroll_with_recovery_phrase(&payload, phrase, x25519_secret, ed25519_signing)
            .map_err(|e| format!("enroll: {e}"))?;
        drop(state_guard);

        // Persist device-privkey for this device using the keys RETURNED
        // by the method (same keys the registry and keywrap were built
        // with — guarantees consistency). Sealed at birth under the
        // verified KEK's devkey seal subkey, 0600 atomic via seal_file.
        let privkey_data = serde_json::json!({
            "device_id": result.device_id.to_string(),
            "x25519_private": hex::encode(result.x25519_secret.to_bytes()),
            "ed25519_private": hex::encode(result.ed25519_signing.to_bytes()),
            "hybrid_private": hex::encode(*hybrid_seed),
        });
        drop(hybrid_seed);
        let privkey_path = vault_path.join("meta/device-privkey.json");
        let privkey_json =
            serde_json::to_string_pretty(&privkey_data).map_err(|e| format!("{e}"))?;
        baluard_core::vault::device_privkey::seal_file(
            &privkey_path,
            &privkey_json,
            &devkey_seal,
            Some(result.device_id),
        )
        .map_err(|e| format!("seal privkey: {e}"))?;

        // The sealed privkey is on disk now, so the enrollment commit can
        // sign. Must land before any unlock tail pull can run (see the
        // commit_enrollment_bundle doc for the outage it closes).
        crate::providers::commit_enrollment_bundle(
            &vault_path,
            result.device_id,
            Some(&devkey_seal),
        );

        // F3 fix: update self.0.inner under write lock so in-process state holds the new device_id
        {
            let mut guard = self.0.inner.write().await;
            if let Some(handle) = guard.as_mut() {
                handle.device_id = result.device_id;
                handle.device_manager = dm;
                let reg_json = std::fs::read_to_string(vault_path.join("meta/devices.json"))
                    .map_err(|e| format!("reading devices.json: {e}"))?;
                let reg = serde_json::from_str(&reg_json)
                    .map_err(|e| format!("parse devices.json: {e}"))?;
                handle.registry = reg;
            }
        }

        let json = serde_json::json!({
            "device_id": result.device_id.to_string(),
            "name": result.entry.name,
            "enrollment_policy": "personal",
            "non_destructive": true,
        });
        Ok(json.to_string())
    }
}
