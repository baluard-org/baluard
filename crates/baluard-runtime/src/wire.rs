//! Shared JSON wire-dispatch adapter over [`crate::state::VaultState`] and its domain handles.

use base64::Engine;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use zeroize::{Zeroize, Zeroizing};

use crate::autosync::SYNC_OP_TIMEOUT;
use crate::bridge_policy::{
    first_device_id, provider_assert_args, provider_register_args, store_registered_args,
};
use crate::error::RuntimeError;
use crate::state::VaultState;

#[derive(Debug)]
pub struct WireReply {
    pub body: String,
}

/// Optional host-specific hooks around network-facing **Vault Sync** wire actions.
pub trait WireHooks: Send + Sync {
    fn before_sync_network(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }

    fn on_remote_configured<'a>(
        &'a self,
        _vault_path: &'a Path,
        _url: &'a str,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async {})
    }
}

pub struct NoopWireHooks;
impl WireHooks for NoopWireHooks {}

#[derive(serde::Deserialize)]
struct ImportFormatOnly {
    #[serde(default)]
    format: String,
}

const MAX_BACKUP_CONTAINER_BYTES: u64 = 300 * 1024 * 1024;

#[derive(serde::Deserialize)]
pub struct ExportPayload {
    #[serde(default = "default_export_format")]
    pub format: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub out_path: Option<String>,
}

impl Drop for ExportPayload {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.password {
            s.zeroize();
        }
        if let Some(ref mut s) = self.passphrase {
            s.zeroize();
        }
    }
}

fn default_export_format() -> String {
    "json".to_string()
}

pub fn export_carries_out_path(payload: &str) -> bool {
    serde_json::from_str::<ExportPayload>(payload)
        .ok()
        .is_some_and(|p| p.out_path.as_deref().is_some_and(|s| !s.is_empty()))
}

#[derive(serde::Deserialize)]
struct ChangePasswordPayload {
    #[serde(default)]
    old_password: Option<String>,
    #[serde(default)]
    new_password: Option<String>,
}

impl Drop for ChangePasswordPayload {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.old_password {
            s.zeroize();
        }
        if let Some(ref mut s) = self.new_password {
            s.zeroize();
        }
    }
}

#[derive(serde::Deserialize)]
struct RotateRecoveryPayload {
    #[serde(default)]
    old_password: Option<String>,
}

impl Drop for RotateRecoveryPayload {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.old_password {
            s.zeroize();
        }
    }
}

#[derive(serde::Deserialize)]
struct EncryptedImportPayload {
    #[serde(default)]
    in_path: Option<String>,
    #[serde(default)]
    passphrase: Option<String>,
}

impl Drop for EncryptedImportPayload {
    fn drop(&mut self) {
        if let Some(ref mut s) = self.in_path {
            s.zeroize();
        }
        if let Some(ref mut s) = self.passphrase {
            s.zeroize();
        }
    }
}

fn extract_flag(payload: &str, key: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| v.get(key).and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

fn extract_backend(payload: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| {
            v.get("backend")
                .and_then(|b| b.as_str())
                .map(str::to_string)
        })
        .filter(|s| !s.is_empty())
}

pub async fn verify_seal_change_password(
    state: &VaultState,
    master_password: &str,
) -> Result<(), String> {
    if master_password.is_empty() {
        return Err("Master password required.".to_string());
    }
    let vault_key = state.vault_path.to_string_lossy().into_owned();
    let permit = crate::rate_limit::claim_vault_attempt(&vault_key)?;
    match state.auth().verify_master_password(master_password).await {
        Ok(()) => {
            permit.commit_success();
            Ok(())
        }
        Err(e) => {
            if matches!(e, RuntimeError::WrongPassword) {
                permit.commit_failure();
            } else {
                permit.commit_neutral();
            }
            Err(e.to_string())
        }
    }
}

#[cfg(feature = "git-sync")]
async fn handle_sync_conflict_resolve(
    state: &VaultState,
    payload_str: &str,
) -> Result<String, String> {
    let payload: serde_json::Value = serde_json::from_str(payload_str)
        .map_err(|e| format!("invalid conflict.resolve payload: {e}"))?;
    let verdict = payload["verdict"]
        .as_str()
        .ok_or_else(|| "missing \"verdict\" (keep_local|keep_remote|keep_both)".to_string())?;
    state.sync().conflict_resolve_verdict(verdict).await
}

#[cfg(not(feature = "git-sync"))]
async fn handle_sync_conflict_resolve(
    _state: &VaultState,
    _payload_str: &str,
) -> Result<String, String> {
    Err("git-sync feature disabled".to_string())
}

#[derive(Clone, Copy)]
pub struct WireAdapter<'a>(pub(crate) &'a VaultState);

impl<'a> WireAdapter<'a> {
    /// Parse `payload` JSON once, dispatch `action` against the domain handles,
    /// serialize the canonical wire reply, and unconditionally zeroize `payload`
    /// before returning.
    pub async fn dispatch(
        &self,
        action: &str,
        payload: &mut String,
        hooks: &dyn WireHooks,
    ) -> Result<WireReply, RuntimeError> {
        let payload = Zeroizing::new(std::mem::take(payload));
        match action {
            "vault.lock" => match self.0.lock().await {
                Ok(()) => Ok(WireReply {
                    body: "locked".into(),
                }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // H1 fix: master password change (token required)
            "vault.change_password" => {
                let payload: ChangePasswordPayload = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(e) => return Err(RuntimeError::Internal(format!("Invalid JSON: {e}"))),
                };
                let old_pw = match payload.old_password.as_deref() {
                    Some(s) => s,
                    None => return Err(RuntimeError::Internal("missing old_password".into())),
                };
                let new_pw = match payload.new_password.as_deref() {
                    Some(s) => s,
                    None => return Err(RuntimeError::Internal("missing new_password".into())),
                };
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                match self.0.auth().change_master_password(old_pw, new_pw).await {
                    Ok(()) => {
                        permit.commit_success();
                        Ok(WireReply { body: "{}".into() })
                    }
                    Err(e) => {
                        // The core returns Corrupt("old master password incorrect");
                        // only that failure burns the shared budget (permit Drop
                        // records an uncommitted slot as a failure).
                        let msg = e.to_string();
                        if msg.contains("old master password incorrect") {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(RuntimeError::Internal(msg))
                    }
                }
            }

            // Recovery phrase rotation (token required, password gated in core).
            // Rides COVER so the rotated escrow commits and pushes promptly:
            // until the swap reaches the remote, the OLD phrase still opens the
            // remote copy, and a lost device would recover against the stale
            // escrow with a phrase the ceremony said was dead (review F1).
            "vault.rotate_recovery" => {
                let payload: RotateRecoveryPayload = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(e) => return Err(RuntimeError::Internal(format!("Invalid JSON: {e}"))),
                };
                let old_pw = match payload.old_password.as_deref() {
                    Some(s) => s,
                    None => return Err(RuntimeError::Internal("missing old_password".into())),
                };
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                match self.0.auth().rotate_recovery_phrase(old_pw).await {
                    Ok(json) => {
                        permit.commit_success();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        // The core returns Corrupt("old master password incorrect");
                        // only that failure burns the shared budget (permit Drop
                        // records an uncommitted slot as a failure).
                        let msg = e.to_string();
                        if msg.contains("old master password incorrect") {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(RuntimeError::Internal(msg))
                    }
                }
            }

            // vault.info: token NOT required (no secret data, used as pre-flight by CLI)
            "vault.info" => match self.0.info().await {
                Ok(info) => Ok(WireReply { body: (info) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.is_admin_device" => match self.0.spaces().is_admin_device().await {
                Ok(is_admin) => {
                    let json = serde_json::json!({"is_admin": is_admin});
                    Ok(WireReply {
                        body: json.to_string(),
                    })
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Cipher CRUD (token required, enforced above) ──
            "vault.list" => match self.0.ciphers().list_cipher_meta().await {
                Ok(metas) => {
                    let json = serde_json::json!({"ciphers": metas});
                    Ok(WireReply {
                        body: json.to_string(),
                    })
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.list_full" => match self.0.ciphers().full_envelope().await {
                Ok(json) => match serde_json::to_string(&json) {
                    Ok(s) => Ok(WireReply { body: (s) }),
                    Err(e) => Err(RuntimeError::Internal(format!("Serialization: {e}"))),
                },
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // Snapshot entry-list walk: page zero returns the sorted id list
            // plus meta lists; explicit id chunks fetch the envelopes. Replaces
            // offset pagination, which skipped entries when the unlock-time
            // sync pull reordered the live list between page calls.
            "vault.list_ids" => match self.0.ciphers().list_ids_envelope().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.list_full_batch" => {
                match self.0.ciphers().list_full_batch(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.get" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                let (id, decrypt) =
                    match serde_json::from_str::<serde_json::Value>(payload.as_str()) {
                        Ok(v) => (
                            v["id"].as_str().unwrap_or("").to_string(),
                            v["decrypt"].as_bool().unwrap_or(false),
                        ),
                        Err(_) => (payload.as_str().to_string(), false),
                    };
                match self.0.ciphers().get_cipher(&id, decrypt).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.add" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher JSON in payload").into(),
                    ));
                }
                match self.0.ciphers().add_cipher(payload.as_str()).await {
                    Ok(id) => Ok(WireReply { body: (id) }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.update" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing update JSON in payload").into(),
                    ));
                }
                match self.0.ciphers().update_cipher(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("updated").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "cipher.clone" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().clone_cipher(payload.as_str()).await {
                    Ok(id) => Ok(WireReply { body: (id) }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "cipher.convert" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(("Missing convert payload").into()));
                }
                match self.0.ciphers().convert_cipher(payload.as_str()).await {
                    Ok(report) => Ok(WireReply { body: (report) }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "packages.export" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
                let contact = parsed["contact"].as_str().unwrap_or("");
                if cipher_id.is_empty() || contact.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id or contact in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .export_item_package(cipher_id, contact)
                    .await
                {
                    Ok(b64) => Ok(WireReply {
                        body: (serde_json::json!({ "package": b64 }).to_string()),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "packages.import" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(package) = parsed["package"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing package in payload").into(),
                    ));
                };
                match self.0.spaces().import_item_package(package).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "reveals.export_contact" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
                let contact = parsed["contact"].as_str().unwrap_or("");
                let Some(expires_at) = parsed["expires_at"].as_u64() else {
                    return Err(RuntimeError::Internal(
                        ("Missing expires_at in payload").into(),
                    ));
                };
                let include_totp = parsed["include_totp"].as_bool().unwrap_or(false);
                if cipher_id.is_empty() || contact.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id or contact in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .export_contact_reveal(cipher_id, contact, expires_at, include_totp)
                    .await
                {
                    Ok(reveal_b64) => Ok(WireReply {
                        body: (serde_json::json!({ "reveal": reveal_b64 }).to_string()),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "reveals.export_guest" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
                let Some(expires_at) = parsed["expires_at"].as_u64() else {
                    return Err(RuntimeError::Internal(
                        ("Missing expires_at in payload").into(),
                    ));
                };
                let include_totp = parsed["include_totp"].as_bool().unwrap_or(false);
                if cipher_id.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .export_guest_reveal(cipher_id, expires_at, include_totp)
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "reveals.open_contact" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(reveal) = parsed["reveal"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing reveal in payload").into()));
                };
                match self.0.spaces().open_contact_reveal(reveal).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "contacts.list" => match self.0.spaces().contacts_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "contacts.my_card" => match self.0.spaces().my_contact_card().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "contacts.import_card" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                if parsed["card"].as_str().unwrap_or("").is_empty() {
                    return Err(RuntimeError::Internal(("Missing card in payload").into()));
                }
                match self.0.spaces().contacts_import_card(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "contacts.mark_verified" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                if parsed["identity_signing_pubkey"]
                    .as_str()
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(RuntimeError::Internal(
                        ("Missing identity_signing_pubkey in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .contacts_mark_verified(payload.as_str())
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "contacts.remove" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                if parsed["identity_signing_pubkey"]
                    .as_str()
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(RuntimeError::Internal(
                        ("Missing identity_signing_pubkey in payload").into(),
                    ));
                }
                match self.0.spaces().contacts_remove(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.publish" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
                let contact = parsed["contact"].as_str().unwrap_or("");
                let Some(outbox_path) = parsed["outbox_path"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_path in payload").into(),
                    ));
                };
                if cipher_id.is_empty() || contact.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id or contact in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .outbox_publish(outbox_path, cipher_id, contact)
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.unpublish" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
                let Some(outbox_path) = parsed["outbox_path"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_path in payload").into(),
                    ));
                };
                if cipher_id.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id in payload").into(),
                    ));
                }
                match self
                    .0
                    .spaces()
                    .outbox_unpublish(outbox_path, cipher_id)
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.revoke" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(outbox_path) = parsed["outbox_path"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_path in payload").into(),
                    ));
                };
                match self.0.spaces().outbox_revoke(outbox_path).await {
                    Ok(()) => Ok(WireReply {
                        body: (serde_json::json!({ "ok": true }).to_string()),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.list" => match self.0.spaces().outbox_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "outbox.link" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(outbox_path) = parsed["outbox_path"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_path in payload").into(),
                    ));
                };
                match self.0.spaces().outbox_link(outbox_path).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.links" => match self.0.spaces().outbox_links().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "outbox.forget" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(outbox_id) = parsed["outbox_id"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_id in payload").into(),
                    ));
                };
                match self.0.spaces().outbox_forget(outbox_id).await {
                    Ok(()) => Ok(WireReply {
                        body: (serde_json::json!({ "ok": true }).to_string()),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.read" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(outbox_id) = parsed["outbox_id"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_id in payload").into(),
                    ));
                };
                let Some(cipher_id) = parsed["cipher_id"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher_id in payload").into(),
                    ));
                };
                match self.0.spaces().outbox_read(outbox_id, cipher_id).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.entries" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(outbox_id) = parsed["outbox_id"].as_str() else {
                    return Err(RuntimeError::Internal(
                        ("Missing outbox_id in payload").into(),
                    ));
                };
                match self.0.spaces().outbox_entries(outbox_id).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "outbox.resync" => match self.0.spaces().outbox_resync().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "cipher.set_collection" => match self
                .0
                .spaces()
                .cipher_set_collection(payload.as_str())
                .await
            {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.sweep" => match self.0.spaces().collections_sweep().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // S3-7a: Space Meta Key groundwork (store + per-member wraps).
            // S3-7b: space.flip moves the vault to team shape.
            "space.prepare" => match self.0.spaces().space_prepare().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.status" => match self.0.spaces().space_status().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.flip" => match self.0.spaces().space_flip().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.convert_family" => match self.0.spaces().space_convert_family().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // S3-7b completion: the flip surface's rotate-now step. The core
            // op carries the admin + quorum gates.
            "space.rotate_root" => match self.0.spaces().space_rotate_root().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // ── S4-7: Space Recovery Kit (admin; the core gate is the same
            // one policies uses) ──
            // ── Legacy Contact (owner side; token-gated by default) ──
            "legacy.status" => match self.0.spaces().legacy_status().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "legacy.arm" => match self.0.spaces().legacy_arm(payload.as_str()).await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "legacy.close" => match self.0.spaces().legacy_close(payload.as_str()).await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "legacy.resend" => match self.0.spaces().legacy_resend().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.kit_enable" => match self.0.spaces().space_kit_enable().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.kit_disable" => match self.0.spaces().space_kit_disable().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.kit_status" => match self.0.spaces().space_kit_status().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // S3-8: remote migration (admin) + address status read.
            "space.migrate" => match self.0.spaces().space_migrate(payload.as_str()).await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.remote" => match self.0.spaces().space_remote().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // ── S3-9: Space settings (§6.5 foundation knobs) ──
            "space.settings" => match self.0.spaces().space_settings_get().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "space.settings_set" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(("Missing settings payload").into()));
                }
                match self.0.spaces().space_settings_set(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("{\"ok\":true}".to_string()),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            // ── S4-1: sensitive-op approvals (§6.5 quorum_admin_ops) ──
            "approvals.list" => match self.0.spaces().approvals_pending().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "access.review" => match self.0.spaces().access_review().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "activity.timeline" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let limit = parsed["limit"].as_u64().unwrap_or(100);
                match self.0.spaces().activity_timeline(limit).await {
                    Ok(v) => Ok(WireReply { body: (v) }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "policies.set" => match self.0.spaces().policies_set(payload.as_str()).await {
                Ok(()) => Ok(WireReply {
                    body: ("{\"ok\":true}".to_string()),
                }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "policies.list" => match self.0.spaces().policies_list().await {
                Ok(v) => Ok(WireReply { body: (v) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "collections.create" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(name) = parsed["name"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing name in payload").into()));
                };
                match self.0.spaces().collection_create(name).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.list" => match self.0.spaces().collections_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.rename" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(id) = parsed["id"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing id in payload").into()));
                };
                let Some(name) = parsed["name"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing name in payload").into()));
                };
                match self.0.spaces().collection_rename(id, name).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.delete" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(id) = parsed["id"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing id in payload").into()));
                };
                match self.0.spaces().collection_delete(id).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.grant" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(id) = parsed["id"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing id in payload").into()));
                };
                match self.0.spaces().collection_grant(id, &parsed).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.revoke" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(id) = parsed["id"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing id in payload").into()));
                };
                match self.0.spaces().collection_revoke(id, &parsed).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── S4-2: groups ──
            "groups.list" => match self.0.spaces().groups_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "groups.create" => match self.0.spaces().group_create(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "groups.rename" => match self.0.spaces().group_rename(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "groups.delete" => match self.0.spaces().group_delete(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "groups.member_add" => match self.0.spaces().group_member_add(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "groups.member_remove" => {
                match self.0.spaces().group_member_remove(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "templates.create" => match self.0.spaces().templates_create(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── S3-6: request-access JIT ──
            "collections.request_access" => match self
                .0
                .spaces()
                .collection_request_access(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.requests_mine" => match self.0.spaces().collection_requests_mine().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.requests_withdraw" => {
                match self
                    .0
                    .spaces()
                    .collection_requests_withdraw(payload.as_str())
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.requests_list" => match self.0.spaces().collection_requests_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.requests_approve" => {
                match self
                    .0
                    .spaces()
                    .collection_requests_approve(payload.as_str())
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "collections.requests_deny" => match self
                .0
                .spaces()
                .collection_requests_deny(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.catalog_set" => match self
                .0
                .spaces()
                .collection_catalog_set(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "collections.catalog_list" => match self.0.spaces().collection_catalog_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "templates.list" => match self.0.spaces().templates_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "templates.delete" => {
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(_) => serde_json::json!({}),
                };
                let Some(id) = parsed["id"].as_str() else {
                    return Err(RuntimeError::Internal(("Missing id in payload").into()));
                };
                match self.0.spaces().template_delete(id).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "cipher.totp_code" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                // The wire shape is {id, url?, vault_slug?} (the extension
                // sends JSON; B3's origin binding parses the same object).
                // Older callers and tests pass a bare UUID - keep both.
                let id = serde_json::from_str::<serde_json::Value>(payload.as_str())
                    .ok()
                    .and_then(|v| v["id"].as_str().map(str::to_string))
                    .unwrap_or_else(|| payload.as_str().to_string());
                match self.0.ciphers().totp_code(&id).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "folder.list" => match self.0.ciphers().list_folders().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "folder.create" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing folder name in payload").into(),
                    ));
                }
                match self.0.ciphers().create_folder(payload.as_str()).await {
                    Ok(id) => Ok(WireReply { body: (id) }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "folder.rename" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing folder rename JSON in payload").into(),
                    ));
                }
                match self.0.ciphers().rename_folder(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("renamed").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "folder.delete" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing folder UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().delete_folder(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("deleted").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "tag.list" => match self.0.ciphers().list_tags().await {
                Ok(resp) => Ok(WireReply {
                    body: (&resp).into(),
                }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "tag.create" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing tag name in payload").into(),
                    ));
                }
                match self.0.ciphers().create_tag(payload.as_str()).await {
                    Ok(resp) => Ok(WireReply {
                        body: (&resp).into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "tag.rename" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing tag rename JSON in payload").into(),
                    ));
                }
                match self.0.ciphers().rename_tag(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("renamed").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "tag.delete" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing tag name in payload").into(),
                    ));
                }
                match self.0.ciphers().delete_tag(payload.as_str()).await {
                    Ok(resp) => Ok(WireReply {
                        body: (&resp).into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "tag.rebuild_index" => match self.0.ciphers().rebuild_tag_index().await {
                Ok(resp) => Ok(WireReply {
                    body: (&resp).into(),
                }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.delete" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().delete_cipher(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("deleted").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.trash.list" => match self.0.ciphers().list_trash_ids().await {
                Ok(ids) => {
                    let json = serde_json::json!({"cipher_ids": ids});
                    Ok(WireReply {
                        body: json.to_string(),
                    })
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.trash.restore" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().restore_cipher(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("restored").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.trash.purge" => {
                let days = payload.parse::<u32>().unwrap_or(30);
                match self.0.ciphers().purge_old_trash(days).await {
                    Ok(count) => {
                        let json = serde_json::json!({"purged_count": count});
                        Ok(WireReply {
                            body: json.to_string(),
                        })
                    }
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.empty" => {
                // Phrase-gated destructive op: rate-limit like the enroll
                // route (a failure burns an attempt, a success commits).
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                match self.0.ciphers().vault_empty(payload.as_str()).await {
                    Ok(json) => {
                        permit.commit_success();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        // Burn an attempt only for phrase rejections. A failed
                        // push or a timeout after the wipe is not an auth
                        // failure: locking vault.unlock for it would strand
                        // the recovery the command exists to document.
                        if let Some(stripped) = e.strip_prefix("phrase rejected: ") {
                            permit.commit_failure();
                            Err(RuntimeError::Internal(stripped.to_string()))
                        } else {
                            Err(RuntimeError::Internal(e))
                        }
                    }
                }
            }

            "vault.archive" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().archive_cipher(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("archived").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.unarchive" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing cipher UUID in payload").into(),
                    ));
                }
                match self.0.ciphers().unarchive_cipher(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("unarchived").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.list_archived" => match self.0.ciphers().list_archived_meta().await {
                Ok(metas) => {
                    let json = serde_json::json!({"ciphers": metas});
                    Ok(WireReply {
                        body: json.to_string(),
                    })
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.devices" => match self.0.devices().list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Sync (token required, enforced above) ──
            "sync.init" => match self.0.sync().sync_init().await {
                Ok(out) => {
                    let commit_info = out
                        .initial_commit
                        .as_deref()
                        .map(|id| format!("Initial commit: {}", &id[..7.min(id.len())]))
                        .unwrap_or_else(|| "Repo initialized".into());
                    Ok(WireReply {
                        body: format!("Git repo initialized. {commit_info}"),
                    })
                }
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },
            "sync.remote" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing remote URL in payload").into(),
                    ));
                }
                let url = payload.as_str().to_string();
                match self.0.sync().sync_remote(&url).await {
                    Ok(out) => {
                        hooks
                            .on_remote_configured(&self.0.vault_path, &out.url)
                            .await;
                        let mut msg = format!("Remote 'origin' set to: {}", out.url);
                        if out.cleared_stale_credentials {
                            msg.push_str(
                            " Stored custom credentials were for the previous host and were removed.",
                        );
                        }
                        Ok(WireReply { body: (msg) })
                    }
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.push" => {
                hooks.before_sync_network().await;
                match self.0.sync().sync_push().await {
                    Ok(out) => {
                        let msg = if out.committed {
                            "Committed pending changes and pushed to origin."
                        } else {
                            "Pushed to origin."
                        };
                        Ok(WireReply { body: (msg).into() })
                    }
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.pull" => {
                hooks.before_sync_network().await;
                match self.0.sync().sync_pull().await {
                    Ok(out) => {
                        let mut msg = match out.kind {
                            crate::sync::PullKind::AlreadyUpToDate => {
                                "Already up to date.".to_string()
                            }
                            crate::sync::PullKind::FastForward => {
                                "Fast-forwarded to latest.".to_string()
                            }
                            crate::sync::PullKind::Merged => "Merged remote changes.".to_string(),
                        };
                        if let Some(aborted_epoch) = out.aborted_epoch {
                            msg.push_str(&format!(
                            " WARNING: Rotation for epoch {aborted_epoch} was aborted by another device."
                        ));
                        }
                        Ok(WireReply { body: (msg) })
                    }
                    Err(crate::sync::BaluardError::Sync(crate::sync::SyncError::Conflict(
                        files,
                    ))) => Err(RuntimeError::Internal(format!(
                        "Merge conflict in {files}. Resolution required."
                    ))),
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.now" => {
                hooks.before_sync_network().await;
                match self.0.sync().sync_now().await {
                    Ok(report) => Ok(WireReply {
                        body: (report.tag().to_string()),
                    }),
                    Err(crate::sync::BaluardError::Vault(crate::sync::VaultError::Locked)) => Err(
                        RuntimeError::Internal("Vault is locked. Unlock first.".into()),
                    ),
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.revoke" => {
                hooks.before_sync_network().await;
                let parsed: serde_json::Value =
                    serde_json::from_str(payload.as_str()).unwrap_or_default();
                let commit = parsed["commit"].as_str().unwrap_or("");
                let reason = parsed["reason"].as_str().unwrap_or("");
                match self.0.sync().sync_revoke(commit, reason).await {
                    Ok(out) => Ok(WireReply {
                        body: format!(
                            "Revoked {} (entry #{}). Manifest pushed.",
                            out.commit, out.entry_seq
                        ),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.status" => match self.0.sync().sync_status().await {
                Ok(st) => {
                    if !st.initialized {
                        return Err(RuntimeError::Internal(
                            "No git repository initialized.".into(),
                        ));
                    }
                    let work_tree = if st.dirty {
                        format!("dirty ({} staged, {} unstaged)", st.staged, st.unstaged)
                    } else {
                        "clean".into()
                    };
                    let mut result = format!("Working tree: {work_tree}");
                    if !st.recent_commits.is_empty() {
                        result.push_str("\nRecent commits:");
                        for c in &st.recent_commits {
                            let ts = chrono::DateTime::from_timestamp(c.time, 0)
                                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                                .unwrap_or_default();
                            result.push_str(&format!(
                                "\n  {} {} <{}>",
                                &c.id[..7.min(c.id.len())],
                                c.message.trim(),
                                ts
                            ));
                        }
                    }
                    Ok(WireReply { body: (result) })
                }
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },
            "sync.removal_notice" => match self.0.spaces().removal_notice().await {
                Ok(msg) => Ok(WireReply { body: (msg) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "sync.log" => {
                let limit: usize = if payload.is_empty() {
                    10
                } else {
                    payload.parse().unwrap_or(10)
                };
                match self.0.sync().sync_log(limit).await {
                    Ok(log) => {
                        if log.is_empty() {
                            return Ok(WireReply {
                                body: ("No commits.".to_string()),
                            });
                        }
                        let mut result = String::new();
                        for c in &log {
                            let ts = chrono::DateTime::from_timestamp(c.time, 0)
                                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                                .unwrap_or_default();
                            result.push_str(&format!(
                                "{} {} {}\n",
                                &c.id[..7.min(c.id.len())],
                                ts,
                                c.message.trim()
                            ));
                        }
                        result.push_str(&format!("\n{} commit(s)", log.len()));
                        Ok(WireReply { body: (result) })
                    }
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }
            "sync.diagnostics" => {
                // Payload ignored; the report never carries user-typed text.
                match tokio::time::timeout(SYNC_OP_TIMEOUT, crate::diagnostics::snapshot(self.0))
                    .await
                {
                    Ok(Ok(snap)) => match serde_json::to_string(&snap) {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(format!("JSON error: {e}"))),
                    },
                    Ok(Err(e)) => Err(RuntimeError::Internal(e)),
                    Err(_) => Err(RuntimeError::Internal(("diagnostics timed out").into())),
                }
            }
            "sync.status_json" => match self.0.sync().sync_status().await {
                Ok(st) => {
                    let last_commit = st.recent_commits.first().map(|c| {
                        serde_json::json!({
                            "id": c.id,
                            "message": c.message.trim(),
                            "time": c.time,
                        })
                    });
                    let resp = if !st.initialized {
                        serde_json::json!({
                            "initialized": false,
                            "has_remote": false,
                            "remote_url": null,
                            "provider": null,
                            "dirty": false
                        })
                    } else {
                        serde_json::json!({
                            "initialized": true,
                            "has_remote": st.has_remote,
                            "remote_url": st.remote_url,
                            "provider": st.provider,
                            "dirty": st.dirty,
                            "last_commit": last_commit,
                            "last_synced": st.last_synced,
                        })
                    };
                    match serde_json::to_string(&resp) {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(format!("JSON error: {e}"))),
                    }
                }
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },
            "sync.autosync_status" => {
                if !self.0.autosync.is_active().await {
                    let has_remote = self.0.sync().sync_has_remote().await.unwrap_or(false);
                    if has_remote {
                        let dn = first_device_id(&self.0.vault_path);
                        self.0.ensure_autosync_active(dn).await;
                    }
                }
                let status = self.0.sync().sync_autosync_status().await;
                match serde_json::to_string(&status) {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(format!("JSON error: {e}"))),
                }
            }
            "sync.autosync_nudge_pull" => {
                if self.0.autosync.focus_pull_due().await {
                    hooks.before_sync_network().await;
                    let dn = self.0.device_id().await;
                    self.0.autosync.on_foreground(dn).await;
                }
                Ok(WireReply { body: "{}".into() })
            }
            "sync.p2p.enable" => match self.0.sync().p2p_enable().await {
                Ok(st) => serde_json::to_string(&st)
                    .map(|body| WireReply { body })
                    .map_err(|e| RuntimeError::Internal(format!("JSON error: {e}"))),
                Err(crate::sync::BaluardError::Vault(crate::sync::VaultError::Locked)) => Err(
                    RuntimeError::Internal("Vault is locked. Unlock first.".into()),
                ),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },
            "sync.p2p.status" => serde_json::to_string(&self.0.sync().p2p_status().await)
                .map(|body| WireReply { body })
                .map_err(|e| RuntimeError::Internal(format!("JSON error: {e}"))),
            "sync.p2p.disable" => {
                let st = self.0.sync().p2p_disable().await;
                serde_json::to_string(&st)
                    .map(|body| WireReply { body })
                    .map_err(|e| RuntimeError::Internal(format!("JSON error: {e}")))
            }
            "sync.p2p.sync" => match self.0.sync().p2p_sync(payload.trim()).await {
                Ok(out) => Ok(WireReply {
                    body: (serde_json::json!({ "synced": true, "outcome": format!("{out:?}") })
                        .to_string()),
                }),
                Err(crate::sync::BaluardError::Vault(crate::sync::VaultError::Locked)) => Err(
                    RuntimeError::Internal("Vault is locked. Unlock first.".into()),
                ),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },
            // Phase 2b: read the head conflict paused for user decision. Returns
            // masked details (no secret values). The frontend ConflictResolution
            // panel consumes this. 2b-2: decrypt base/local/remote, run
            // merge_ciphers. Auto-merges (Merged) with no UI prompt; surfaces
            // masked details (Conflict) or a cross_epoch flag (decrypt failure)
            // for a user verdict via sync.conflict.resolve.
            "sync.conflict" => {
                // Fast path: nothing pending → skip the decrypt entirely.
                if self.0.autosync.pending_conflict_count().await == 0 {
                    let body = serde_json::json!({ "pending": false, "count": 0 });
                    Ok(WireReply {
                        body: (body.to_string()),
                    })
                } else {
                    match self.0.sync().conflict_decrypt_and_merge().await {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    }
                }
            }
            // Phase 2b: apply the user's verdict to the head conflict + finalize
            // (write the 2-parent merge commit + push). Payload: {"verdict":
            // "keep_local"|"keep_remote"|"keep_both"}. 2b-1 implements
            // keep_local/keep_remote via raw blob selection (no decrypt).
            // keep_both is 2b-3 (new UUID + second entry) and errors here.
            "sync.conflict.resolve" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing verdict JSON in payload").into(),
                    ));
                }
                match handle_sync_conflict_resolve(self.0, payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Settings (token required) ──
            "settings.get" => match self.0.settings_get().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "settings.set" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(
                        ("Missing settings JSON in payload").into(),
                    ));
                }
                match self.0.settings_set(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("settings updated").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "locale.save" => {
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(("Missing lang in payload").into()));
                }
                match self.0.locale_save(payload.as_str()).await {
                    Ok(()) => Ok(WireReply {
                        body: ("locale saved").into(),
                    }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Enterprise audit reporting (token required, disabled by default) ──
            "audit.config.get" => {
                let status = self.0.audit_reporter.status();
                serde_json::to_string(&status)
                    .map(|body| WireReply { body })
                    .map_err(|e| RuntimeError::Internal(format!("JSON error: {e}")))
            }
            "audit.config.set" => {
                let trimmed = payload.trim();
                let parsed: Option<baluard_core::audit_client::AuditServerConfig> =
                    if trimmed.is_empty() || trimmed == "null" {
                        None
                    } else {
                        Some(
                            serde_json::from_str(trimmed)
                                .map_err(|e| RuntimeError::Internal(format!("Invalid JSON: {e}")))?,
                        )
                    };
                match self.0.audit_reporter.configure_and_save(parsed).await {
                    Ok(status) => serde_json::to_string(&status)
                        .map(|body| WireReply { body })
                        .map_err(|e| RuntimeError::Internal(format!("JSON error: {e}"))),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "audit.flush" => {
                let outcome = self.0.audit_reporter.flush_now().await;
                let body = match outcome {
                    baluard_core::audit_client::FlushOutcome::Disabled => {
                        serde_json::json!({ "status": "disabled", "queued_events": self.0.audit_reporter.queue_len() })
                    }
                    baluard_core::audit_client::FlushOutcome::Empty => {
                        serde_json::json!({ "status": "empty", "queued_events": 0 })
                    }
                    baluard_core::audit_client::FlushOutcome::Flushed {
                        accepted,
                        duplicate,
                        rejected,
                    } => {
                        serde_json::json!({
                            "status": "flushed",
                            "accepted": accepted,
                            "duplicate": duplicate,
                            "rejected": rejected,
                            "queued_events": self.0.audit_reporter.queue_len(),
                        })
                    }
                    baluard_core::audit_client::FlushOutcome::Deferred { reason } => {
                        serde_json::json!({
                            "status": "deferred",
                            "reason": reason,
                            "queued_events": self.0.audit_reporter.queue_len(),
                        })
                    }
                };
                Ok(WireReply {
                    body: body.to_string(),
                })
            }

            // ── Favicon (token required) ──
            "favicon.get" => match self.0.ciphers().fetch_favicon(payload.as_str()).await {
                Ok(data) => Ok(WireReply { body: (data) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Batch favicon backfill (token required) ──

            // ── Import (token required) ──
            "vault.import" => {
                // Payload: JSON {"format": "bw-json", "data": "..."}
                // OR for file-based: JSON {"format": "baluard-encrypted",
                // "in_path": ..., "passphrase": ...}. The format is peeked with
                // a secret-free struct first: the encrypted path parses straight
                // into typed fields (§8) so no serde_json::Value — whose strings
                // cannot be zeroized — ever holds the passphrase.
                let peeked: ImportFormatOnly = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(e) => return Err(RuntimeError::Internal(format!("Invalid JSON: {e}"))),
                };
                if baluard_core::import::ImportFormat::from_name(&peeked.format)
                    == Some(baluard_core::import::ImportFormat::BaluardEncrypted)
                {
                    let parsed: EncryptedImportPayload =
                        match serde_json::from_str(payload.as_str()) {
                            Ok(p) => p,
                            Err(e) => {
                                return Err(RuntimeError::Internal(format!(
                                    "Invalid encrypted backup payload: {e}"
                                )));
                            }
                        };

                    let Some(in_path) = parsed.in_path.clone().filter(|s| !s.is_empty()) else {
                        return Err(RuntimeError::Internal(
                            ("Missing in_path for encrypted backup import").into(),
                        ));
                    };
                    let Some(passphrase) = parsed
                        .passphrase
                        .clone()
                        .filter(|s| !s.is_empty())
                        .map(Zeroizing::new)
                    else {
                        return Err(RuntimeError::Internal(
                            ("Missing passphrase for encrypted backup import").into(),
                        ));
                    };
                    // Only regular files, size-capped: a device node or FIFO
                    // could hang or exhaust the daemon.
                    let meta = match std::fs::metadata(in_path.as_str()) {
                        Ok(m) => m,
                        Err(e) => {
                            return Err(RuntimeError::Internal(format!(
                                "Cannot read backup file: {e}"
                            )));
                        }
                    };
                    if !meta.is_file() {
                        return Err(RuntimeError::Internal(
                            ("Backup path is not a regular file").into(),
                        ));
                    }
                    if meta.len() > MAX_BACKUP_CONTAINER_BYTES {
                        return Err(RuntimeError::Internal(("Backup file is too large").into()));
                    }
                    let bytes = match std::fs::read(in_path.as_str()) {
                        Ok(b) => b,
                        Err(e) => {
                            return Err(RuntimeError::Internal(format!(
                                "Failed to read {in_path}: {e}"
                            )));
                        }
                    };
                    return match self
                        .0
                        .ciphers()
                        .import_backup_encrypted(&passphrase, &bytes)
                        .await
                    {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    };
                }
                let parsed: serde_json::Value = match serde_json::from_str(payload.as_str()) {
                    Ok(v) => v,
                    Err(e) => return Err(RuntimeError::Internal(format!("Invalid JSON: {e}"))),
                };
                let format_str = peeked.format.as_str();
                let format = match baluard_core::import::ImportFormat::from_name(format_str) {
                    Some(f) => f,
                    None => {
                        return Err(RuntimeError::Internal(format!(
                            "Unknown import format: {format_str}. Supported: {:?}",
                            baluard_core::import::ImportFormat::all_names()
                        )));
                    }
                };

                let import_result = match format {
                    baluard_core::import::ImportFormat::BaluardEncrypted => {
                        // Handled above, before any serde Value could hold the
                        // passphrase — unreachable.
                        unreachable!("baluard-encrypted import is handled pre-dispatch")
                    }
                    baluard_core::import::ImportFormat::BaluardJson => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        let result = match baluard_core::import::baluard_json::parse_backup(data) {
                            Ok(backup) => {
                                Ok(baluard_core::import::baluard_json::backup_to_import(backup))
                            }
                            Err(e) => Err(e),
                        };
                        match result {
                            Ok(r) => r,
                            Err(e) => {
                                let mut r = baluard_core::import::ImportResult::new();
                                r.skip(e);
                                r
                            }
                        }
                    }
                    baluard_core::import::ImportFormat::BwJson => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::bw_json::parse(data)
                    }
                    baluard_core::import::ImportFormat::BwCsv => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::bw_csv::parse(data)
                    }
                    baluard_core::import::ImportFormat::ChromeCsv => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::chrome_csv::parse(data)
                    }
                    baluard_core::import::ImportFormat::FirefoxCsv => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::firefox_csv::parse(data)
                    }
                    baluard_core::import::ImportFormat::LastPassCsv => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::lastpass_csv::parse(data)
                    }
                    baluard_core::import::ImportFormat::OnePassword1pux => {
                        // 1PUX is binary (ZIP). Data comes as base64.
                        let b64 = parsed["data"].as_str().unwrap_or("");
                        match base64::engine::general_purpose::STANDARD.decode(b64) {
                            Ok(bytes) => baluard_core::import::onepassword_1pux::parse(&bytes),
                            Err(e) => {
                                let mut r = baluard_core::import::ImportResult::new();
                                r.skip(format!("Invalid base64: {e}"));
                                r
                            }
                        }
                    }
                    baluard_core::import::ImportFormat::OnePasswordCsv => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::onepassword_csv::parse(data)
                    }
                    baluard_core::import::ImportFormat::KeePassXml => {
                        let data = parsed["data"].as_str().unwrap_or("");
                        baluard_core::import::keepass_xml::parse(data)
                    }
                };

                match self.0.ciphers().import_ciphers(import_result).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Export (token required) ──
            "vault.export" => {
                // Payload: the format token raw ("baluard", "bw-json", ...)
                // or as JSON {"format", "out_path", "passphrase"} (desktop).
                // Parsed once, straight into typed fields: serde builds the
                // passphrase String directly into the struct, where it is moved
                // into a Zeroizing wrapper — no serde_json::Value ever holds a
                // copy (§8). The raw payload is zeroized right after the parse.
                let is_json = payload.trim().starts_with('{');
                let parsed = if is_json {
                    match serde_json::from_str::<ExportPayload>(payload.as_str()) {
                        Ok(p) => Some(p),
                        Err(e) => {
                            return Err(RuntimeError::Internal(format!("Invalid JSON: {e}")));
                        }
                    }
                } else {
                    None
                };
                let format = match &parsed {
                    Some(p) => p.format.clone(),
                    None => payload.trim().to_string(),
                };
                match format.as_str() {
                    "baluard-encrypted" => {
                        // Path-based transport (§8): the daemon builds and writes
                        // the container itself; only a summary rides back.
                        let Some(parsed) = parsed else {
                            return Err(RuntimeError::Internal(
                            "encrypted export needs the JSON payload with out_path and passphrase".into(),
                        ));
                        };
                        let Some(out_path) = parsed.out_path.clone().filter(|s| !s.is_empty())
                        else {
                            return Err(RuntimeError::Internal(
                                ("Missing out_path for encrypted backup export").into(),
                            ));
                        };
                        let Some(passphrase) = parsed
                            .passphrase
                            .clone()
                            .filter(|s| !s.is_empty())
                            .map(Zeroizing::new)
                        else {
                            return Err(RuntimeError::Internal(
                                ("Missing passphrase for encrypted backup export").into(),
                            ));
                        };
                        let (container, entries) =
                            match self.0.ciphers().export_backup_encrypted(&passphrase).await {
                                Ok(r) => r,
                                Err(e) => return Err(RuntimeError::Internal(e)),
                            };
                        match baluard_core::secret_file::write_secret_file(
                            std::path::Path::new(out_path.as_str()),
                            &container,
                        ) {
                            Ok(()) => Ok(WireReply {
                                body: (serde_json::json!({
                                    "written_bytes": container.len(),
                                    "entries": entries,
                                })
                                .to_string()),
                            }),
                            Err(e) => Err(RuntimeError::Internal(format!(
                                "Failed to write {out_path}: {e}"
                            ))),
                        }
                    }
                    "baluard" | "baluard-backup" | "baluard.vault" => {
                        match self.0.ciphers().export_backup_json().await {
                            Ok(json) => Ok(WireReply { body: json }),
                            Err(e) => Err(RuntimeError::Internal(e)),
                        }
                    }
                    "bw-json" => match self.0.ciphers().export_bw_json().await {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    },
                    "bw-csv" => match self.0.ciphers().export_bw_csv().await {
                        Ok(csv) => Ok(WireReply { body: (csv) }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    },
                    _ => Err(RuntimeError::Internal(format!(
                        "Unknown export format: {format}. Use baluard, bw-json or bw-csv"
                    ))),
                }
            }

            // ── Reprompt verify (token required) ──
            // C23: rate-limited on the vault's unlock key — the master-password
            // verify is an Argon2id oracle, and sharing the key means grinding
            // reprompt locks out vault.unlock as well.
            "vault.reprompt_verify" => {
                // Payload: master password (plaintext)
                if payload.is_empty() {
                    return Err(RuntimeError::Internal(("Missing master password").into()));
                }
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                match self.0.auth().reprompt_verify(payload.as_str()).await {
                    Ok(expires_at) => {
                        permit.commit_success();

                        let json = serde_json::json!({
                            "granted": true,
                            "expires_at": expires_at,
                        })
                        .to_string();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        // Only a wrong password is an oracle attempt: validate
                        // failures or a locked vault must not burn the budget.
                        if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }

                        let msg = if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            "Incorrect master password".to_string()
                        } else {
                            e.to_string()
                        };
                        Err(RuntimeError::Internal(msg))
                    }
                }
            }

            // ── Password health report (token required) ──
            "vault.health" => match self.0.devices().health_report().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Device fleet activity (token required) ──
            "vault.device_activity" => match self.0.devices().device_activity().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Post-quantum security rollout status (token required) ──
            "vault.pq_status" => match self.0.devices().pq_status().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Complete v4 upgrade & rotate epoch (token required) ──
            "vault.pq_rotate_epoch" => {
                let exclude_classic = if payload.trim().is_empty() {
                    false
                } else {
                    serde_json::from_str::<serde_json::Value>(payload.as_str())
                        .ok()
                        .and_then(|v| v["exclude_classic_devices"].as_bool())
                        .unwrap_or(false)
                };
                match self.0.devices().pq_rotate_epoch(exclude_classic).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Enroll this device into an existing vault via recovery phrase ──
            // Non-destructive: existing devices remain in the registry.
            // Requires the vault's `enrollment_policy` to be `Personal`.
            // C22: rate-limited — the phrase verify derives via Argon2id and is
            // grindable like any other secret verify.
            // MOVED: this route is host-level now (a fresh clone can never
            // unlock to satisfy the token gate). See handle_enroll_with_phrase.

            // ── Device revocation (token required) ──
            "device.revoke" => {
                let did = payload.trim().to_string();
                match self.0.devices().device_revoke(&did).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Attachment upload (token required) ──
            "vault.attach_upload" => match self.0.ciphers().attach_upload(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Attachment download (token required) ──
            "vault.attach_download" => {
                match self.0.ciphers().attach_download(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Attachment delete (token required) ──
            "vault.attach_delete" => match self.0.ciphers().attach_delete(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Attachments line compaction (token required) ──
            "vault.attach_compact" => match self.0.devices().attach_compact(payload.as_str()).await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Attachments line status + cleanup acknowledgment (token
            // required; both work on a locked vault — classification needs
            // no keys, only the repository) ──
            "vault.attach_status" => match self.0.devices().attach_status(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.attach_ack" => match self.0.devices().attach_ack(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Guided resolution of a pending line rewrite (token
            // required; pulls, discards stale local copies, acks) ──
            "vault.attach_resolve" => match self.0.devices().attach_resolve(payload.as_str()).await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Message board status + compaction acknowledgment (token
            // required; all three work on a locked vault — classification
            // and compaction need no vault keys, only the signing key) ──
            "vault.msg_status" => match self.0.devices().msg_board_status(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.msg_ack" => match self.0.devices().msg_board_ack(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.msg_compact" => match self.0.devices().msg_compact(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Standalone ephemeral access approvals (ADR 0119) ────────
            "vault.standalone_requests" => {
                match self.0.devices().standalone_requests(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.approve_standalone" => {
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let res = self.0.devices().approve_standalone(payload.as_str()).await;

                match res {
                    Ok(json) => {
                        permit.commit_success();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        if e == "master password incorrect" {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(RuntimeError::Internal(e))
                    }
                }
            }

            "vault.deny_standalone" => {
                match self.0.devices().deny_standalone(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            // ── Persistent device enrollment over message bus (ADR 0120) ──
            "vault.enroll_requests" => {
                match self.0.devices().enroll_requests(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.approve_enroll" => {
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let res = self.0.devices().approve_enroll(payload.as_str()).await;

                match res {
                    Ok(json) => {
                        permit.commit_success();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        if e == "master password incorrect" {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(RuntimeError::Internal(e))
                    }
                }
            }

            "vault.deny_enroll" => match self.0.devices().deny_enroll(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "vault.begin_remote_enroll" => {
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let res = self.0.devices().begin_remote_enroll(payload.as_str()).await;

                match res {
                    Ok(json) => {
                        permit.commit_success();
                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        if e == "master password incorrect" {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(RuntimeError::Internal(e))
                    }
                }
            }

            "vault.poll_remote_enroll" => {
                match self.0.devices().poll_remote_enroll(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.cancel_remote_enroll" => match self
                .0
                .devices()
                .cancel_remote_enroll(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Biometric unlock (token NOT required for status/unlock) ──
            "vault.biometric_status" => match self.0.auth().biometric_status().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },

            "vault.biometric_enable" => {
                // The enable path verifies the master password: it rides the
                // same per-vault Argon2id-oracle budget as unlock/reprompt.
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let res = match serde_json::from_str::<serde_json::Value>(payload.as_str())
                    .map_err(|e| crate::error::RuntimeError::InvalidInput(e.to_string()))
                    .and_then(|v| {
                        v["password"].as_str().map(str::to_string).ok_or_else(|| {
                            crate::error::RuntimeError::InvalidInput("missing password".into())
                        })
                    }) {
                    Ok(pw) => self.0.auth().biometric_enable(&pw).await,
                    Err(e) => Err(e),
                };
                match res {
                    Ok(json) => {
                        permit.commit_success();

                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        // Only a wrong password is an oracle attempt: validate
                        // failures or a locked vault must not burn the budget.
                        if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }

                        let msg = if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            "Incorrect master password".to_string()
                        } else {
                            e.to_string()
                        };
                        Err(RuntimeError::Internal(msg))
                    }
                }
            }

            "vault.biometric_disable" => match self.0.auth().biometric_disable().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },

            // ── Session PIN Quick Unlock ──
            // pin_status: pre-unlock-safe (in-memory escrow check), NOT token-gated.
            // pin_enable / pin_disable: token-gated (require an unlocked session).
            // pin_unlock: host-level (intercepted above), NOT token-gated.
            // ── Hardware-backed devkey seal ──
            // hw_status: pre-unlock-safe (probe + file kind), NOT token-gated.
            // hw_enable / hw_disable: token-gated (need the unlocked seal key).
            "vault.hw_status" => match self.0.auth().hw_status().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },

            "vault.hw_enable" => {
                match self
                    .0
                    .auth()
                    .hw_enable(
                        extract_flag(payload.as_str(), "consent"),
                        extract_backend(payload.as_str()),
                    )
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e.to_string())),
                }
            }

            // The vault's origin remote URL, for credential and sync UIs.
            "vault.remote_url" => match self.0.sync().git_remote_url().await {
                Ok(url) => {
                    let json = serde_json::json!({ "url": url }).to_string();
                    Ok(WireReply { body: json })
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // Custom-remote credentials: token-gated (writes into the vault
            // directory), but device-local gitignored artifacts — not a cover
            // mutation. The payload carries secrets and zeroizes below.
            "vault.git_credentials_set" => {
                match self.0.sync().git_credentials_set(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.hw_set_consent" => {
                let consent = extract_flag(payload.as_str(), "consent");
                // M4: weakening the per-use confirmation is a downgrade;
                // strengthening is not. The payload carries a secret.
                let gate = if consent {
                    Ok(())
                } else {
                    let pw = serde_json::from_str::<serde_json::Value>(payload.as_str())
                        .ok()
                        .and_then(|v| {
                            v.get("master_password")
                                .and_then(|p| p.as_str().map(str::to_string))
                        })
                        .unwrap_or_default();
                    verify_seal_change_password(self.0, &pw).await
                };
                let result = match gate {
                    Ok(()) => self
                        .0
                        .auth()
                        .hw_set_consent(consent)
                        .await
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e),
                };

                match result {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.hw_disable" => {
                // M4: the token alone must not downgrade the seal.
                let gate = verify_seal_change_password(self.0, payload.as_str()).await;
                let result = match gate {
                    Ok(()) => self.0.auth().hw_disable().await.map_err(|e| e.to_string()),
                    Err(e) => Err(e),
                };

                match result {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "vault.pin_status" => match self.0.auth().pin_status().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },

            "vault.pin_enable" => {
                // Same master-password oracle budget as biometric_enable.
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let res = match serde_json::from_str::<serde_json::Value>(payload.as_str())
                    .map_err(|e| crate::error::RuntimeError::InvalidInput(e.to_string()))
                    .and_then(|v| {
                        let pw = v["password"].as_str().map(str::to_string).ok_or_else(|| {
                            crate::error::RuntimeError::InvalidInput("missing password".into())
                        })?;
                        let pin = v["pin"].as_str().map(str::to_string).ok_or_else(|| {
                            crate::error::RuntimeError::InvalidInput("missing pin".into())
                        })?;
                        Ok((pw, pin))
                    }) {
                    Ok((pw, pin)) => self.0.auth().pin_enable(&pw, &pin).await,
                    Err(e) => Err(e),
                };
                match res {
                    Ok(json) => {
                        permit.commit_success();

                        Ok(WireReply { body: json })
                    }
                    Err(e) => {
                        // Only a wrong password is an oracle attempt: validate
                        // failures or a locked vault must not burn the budget.
                        if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }

                        let msg = if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            "Incorrect master password".to_string()
                        } else {
                            e.to_string()
                        };
                        Err(RuntimeError::Internal(msg))
                    }
                }
            }

            "vault.pin_disable" => match self.0.auth().pin_disable().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e.to_string())),
            },

            "vault.avatar.get" => match self.0.avatar_get().await {
                Ok(b64) => Ok(WireReply { body: (b64) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "vault.avatar.set" => match self.0.avatar_set(payload.as_str()).await {
                Ok(()) => Ok(WireReply { body: "{}".into() }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            "ssh.generate_key" => match self.0.devices().ssh_generate_key(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Generator history ──
            "generator.history_add" => match self
                .0
                .ciphers()
                .generator_history_add(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "generator.history_list" => match self.0.ciphers().generator_history_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "generator.history_clear" => match self.0.ciphers().generator_history_clear().await {
                Ok(()) => Ok(WireReply { body: "{}".into() }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },

            // ── Passkey ceremony (Phase 1) ──
            "passkey.list" => match self.0.ciphers().passkey_list(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.challenge_register" => {
                match self
                    .0
                    .ciphers()
                    .passkey_challenge_register(payload.as_str())
                    .await
                {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            "passkey.finish_register" => match self
                .0
                .ciphers()
                .passkey_finish_register(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.challenge_assert" => match self
                .0
                .ciphers()
                .passkey_challenge_assert(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.verify" => {
                if !self.0.is_unlocked().await {
                    return Err(RuntimeError::Internal(
                        "Vault is locked. Unlock first.".into(),
                    ));
                }
                #[derive(serde::Deserialize)]
                struct MasterPasswordPayload {
                    #[serde(default)]
                    master_password: Zeroizing<String>,
                }
                let pw = serde_json::from_str::<MasterPasswordPayload>(payload.as_str())
                    .map(|p| p.master_password)
                    .unwrap_or_default();
                let vault_key = self.0.vault_path.to_string_lossy().into_owned();
                let permit = crate::rate_limit::claim_vault_attempt(&vault_key)
                    .map_err(RuntimeError::Internal)?;
                let result = match self.0.auth().verify_master_password_for_uv(&pw).await {
                    Ok(()) => {
                        permit.commit_success();
                        Ok("{}".to_string())
                    }
                    Err(e) => {
                        if matches!(e, crate::error::RuntimeError::WrongPassword) {
                            permit.commit_failure();
                        } else {
                            permit.commit_neutral();
                        }
                        Err(e.to_string())
                    }
                };

                match result {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }

            "passkey.provider_register" => match provider_register_args(payload.as_str()) {
                Ok((request_json, origin, cdj, cdh, uv)) => {
                    if let Err(gate) = self.0.auth().uv_bridge_claim_allowed(uv).await {
                        Err(RuntimeError::Internal(gate.to_string()))
                    } else {
                        match self
                            .0
                            .ciphers()
                            .passkey_provider_register(
                                &request_json,
                                &origin,
                                cdj.as_deref(),
                                cdh.as_deref(),
                                uv,
                            )
                            .await
                        {
                            Ok(json) => Ok(WireReply { body: json }),
                            Err(e) => Err(RuntimeError::Internal(e)),
                        }
                    }
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.provider_assert" => match provider_assert_args(payload.as_str()) {
                Ok((request_json, origin, cred, cdj, cdh, uv)) => {
                    if let Err(gate) = self.0.auth().uv_bridge_claim_allowed(uv).await {
                        Err(RuntimeError::Internal(gate.to_string()))
                    } else {
                        match self
                            .0
                            .ciphers()
                            .passkey_provider_assert(
                                &request_json,
                                &origin,
                                &cred,
                                cdj.as_deref(),
                                cdh.as_deref(),
                                uv,
                            )
                            .await
                        {
                            Ok(json) => Ok(WireReply { body: json }),
                            Err(e) => Err(RuntimeError::Internal(e)),
                        }
                    }
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.store_registered" => match store_registered_args(payload.as_str()) {
                Ok((ceremony_id, cipher_id, new_login)) => {
                    match self
                        .0
                        .ciphers()
                        .passkey_store_registered(
                            &ceremony_id,
                            cipher_id.as_deref(),
                            new_login.as_deref(),
                        )
                        .await
                    {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    }
                }
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.consume_assertion" => {
                let ceremony_id = serde_json::from_str::<serde_json::Value>(payload.as_str())
                    .ok()
                    .and_then(|v| {
                        v.get("ceremony_id")
                            .and_then(|x| x.as_str())
                            .map(String::from)
                    })
                    .unwrap_or_default();
                if ceremony_id.is_empty() {
                    Err(RuntimeError::Internal(("Missing 'ceremony_id'").into()))
                } else {
                    match self
                        .0
                        .ciphers()
                        .passkey_consume_assertion(&ceremony_id)
                        .await
                    {
                        Ok(json) => Ok(WireReply { body: json }),
                        Err(e) => Err(RuntimeError::Internal(e)),
                    }
                }
            }
            "passkey.finish_assert" => match self
                .0
                .ciphers()
                .passkey_finish_assert(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.delete" => match self.0.ciphers().passkey_delete(payload.as_str()).await {
                Ok(()) => Ok(WireReply { body: "{}".into() }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "passkey.rename" => match self.0.ciphers().passkey_rename(payload.as_str()).await {
                Ok(()) => Ok(WireReply { body: "{}".into() }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // ── §4.8-1: sharing surfaces (People + join queue + activity) ──
            "members.list" => match self.0.spaces().members_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.invite" => match self.0.spaces().members_invite(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // Family-spaces §5: the guardian-controlled minor flag.
            "members.set_minor" => match self.0.spaces().member_set_minor(payload.as_str()).await {
                Ok(()) => Ok(WireReply { body: "{}".into() }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // Role change: the admin lifecycle op for promotions and
            // demotions (keywraps follow the role core-side).
            "members.set_role" => match self.0.spaces().member_set_role(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // Family-spaces §2: purpose is set once — org from a personal
            // vault (the flip journey's first step), family only through
            // creation.
            "space.set_purpose" => {
                match self.0.spaces().space_set_purpose(payload.as_str()).await {
                    Ok(()) => Ok(WireReply { body: "{}".into() }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            // §4.8-2: the admin pastes the joiner's out-of-band intro code;
            // this is the consuming step that stages the request for approval.
            "requests.stage" => match self.0.spaces().requests_stage(payload.as_str()).await {
                Ok(resp) => Ok(WireReply { body: (resp) }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "requests.list" => match self.0.spaces().requests_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "requests.approve" => match self.0.spaces().requests_approve(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "requests.deny" => match self.0.spaces().requests_deny(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.remove" => match self.0.spaces().members_remove(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.reset" => match self.0.spaces().members_reset(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.transfer" => match self.0.spaces().members_transfer(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.set_email" => {
                match self.0.spaces().members_set_email(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            // Family-spaces §6: the member files the request; admins list
            // and explicitly approve. No background execution anywhere.
            "members.leave" => match self.0.spaces().members_leave_file().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.leave_list" => match self.0.spaces().members_leave_list().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.leave_approve" => match self
                .0
                .spaces()
                .members_leave_approve(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // D61 contest window (family-spaces v1.1): the owner cancels a
            // pending claim; guardians read the pending window.
            "members.contest_cancel" => match self.0.spaces().member_contest_cancel().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.contest_status" => match self.0.spaces().member_contest_status().await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            // Family-spaces section 8: stolen-device journey in one op.
            "members.replace_device" => match self
                .0
                .devices()
                .members_replace_device(payload.as_str())
                .await
            {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "members.claim" => match self.0.spaces().members_claim(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "notices.list" => match self.0.spaces().notices_list(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "activity.events" => match self.0.spaces().activity_events(payload.as_str()).await {
                Ok(json) => Ok(WireReply { body: json }),
                Err(e) => Err(RuntimeError::Internal(e)),
            },
            "activity.refusals" => {
                match self.0.spaces().activity_refusals(payload.as_str()).await {
                    Ok(json) => Ok(WireReply { body: json }),
                    Err(e) => Err(RuntimeError::Internal(e)),
                }
            }
            _ => Err(RuntimeError::UnknownAction(action.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::VaultState;

    #[tokio::test]
    async fn dispatch_autosync_nudge_pull_is_wired() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        struct CountingHooks(Arc<AtomicUsize>);
        impl WireHooks for CountingHooks {
            fn before_sync_network(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        let calls = Arc::new(AtomicUsize::new(0));
        let hooks = CountingHooks(Arc::clone(&calls));

        let mut payload = String::new();
        let reply = state
            .wire()
            .dispatch("sync.autosync_nudge_pull", &mut payload, &hooks)
            .await
            .expect("sync.autosync_nudge_pull should be wired");
        assert_eq!(reply.body, "{}");
        assert_eq!(calls.load(Ordering::SeqCst), 0, "inactive coordinator skips hook");

        state
            .autosync
            .activate("test-device".to_string(), None, None)
            .await;

        let mut payload = String::new();
        let reply = state
            .wire()
            .dispatch("sync.autosync_nudge_pull", &mut payload, &hooks)
            .await
            .expect("sync.autosync_nudge_pull should succeed when active");
        assert_eq!(reply.body, "{}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "active focus pull runs hook once");

        let mut payload = String::new();
        let reply = state
            .wire()
            .dispatch("sync.autosync_nudge_pull", &mut payload, &hooks)
            .await
            .expect("second nudge in cooldown should succeed");
        assert_eq!(reply.body, "{}");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "cooldown skips repeat hook");

        state.autosync.deactivate().await;
    }

    #[tokio::test]
    async fn dispatch_takes_payload_on_success_and_unknown_action() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"TestPass123!","profile":"mobile_low"}"#)
            .await
            .unwrap();

        let mut payload = "{\"secret\":\"must-be-cleared\"}".to_string();
        let res = state
            .wire()
            .dispatch("vault.info", &mut payload, &NoopWireHooks)
            .await;
        assert!(res.is_ok(), "vault.info failed: {res:?}");
        assert!(payload.is_empty(), "payload was not taken on success");

        let mut bad_payload = "{\"secret\":\"also-cleared\"}".to_string();
        let err = state
            .wire()
            .dispatch("no.such.action", &mut bad_payload, &NoopWireHooks)
            .await
            .unwrap_err();
        assert!(matches!(err, RuntimeError::UnknownAction(_)));
        assert!(bad_payload.is_empty(), "payload was not taken on error");
    }

    #[tokio::test]
    async fn change_password_wrong_old_burns_rate_limit_with_seconds() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().to_path_buf();
        let state = VaultState::new(vault_path.clone());
        state
            .create_vault(r#"{"password":"TestPass123!","profile":"mobile_low"}"#)
            .await
            .unwrap();

        let mut p1 = serde_json::json!({
            "old_password": "WrongPassword!",
            "new_password": "NewPassword456!"
        })
        .to_string();
        let err1 = state
            .wire()
            .dispatch("vault.change_password", &mut p1, &NoopWireHooks)
            .await
            .unwrap_err();
        assert!(matches!(err1, RuntimeError::Internal(_)));

        let mut p2 = serde_json::json!({
            "old_password": "WrongPassword!",
            "new_password": "NewPassword456!"
        })
        .to_string();
        let err2 = state
            .wire()
            .dispatch("vault.change_password", &mut p2, &NoopWireHooks)
            .await
            .unwrap_err();
        let msg = err2.to_string();
        assert!(
            msg.contains("Too many failed attempts") && msg.contains("Wait "),
            "expected backoff with seconds, got: {msg}"
        );
        crate::rate_limit::global().record_success(&vault_path.to_string_lossy());
    }
}
