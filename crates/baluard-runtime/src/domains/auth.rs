//! Auth domain handle: quick unlock, master password, hardware seal, UV, and agent grants.

use std::sync::atomic::Ordering;

use baluard_core::error::{BaluardError, VaultError};
use baluard_core::vault::handle::VaultHandle;

use crate::error::{QuickUnlockFailure, RuntimeError};
use crate::state::{UV_VERIFICATION_TTL_SECONDS, VaultState};

#[derive(Clone, Copy)]
pub struct AuthHandle<'a>(pub(crate) &'a VaultState);

impl<'a> AuthHandle<'a> {
    /// A `lock()` racing the password proof must not leave a fresh stamp on
    /// a sealed vault, so the stamp only lands while the generation is
    /// unchanged across the Argon2 verify.
    pub async fn verify_master_password_for_uv(&self, password: &str) -> Result<(), RuntimeError> {
        let lock_gen = self.0.session_generation.load(Ordering::Relaxed);
        self.verify_master_password(password).await?;
        if self.0.session_generation.load(Ordering::Relaxed) == lock_gen {
            self.stamp_uv_verification();
        }
        Ok(())
    }

    fn agent_generation(&self) -> u64 {
        self.0.session_generation.load(Ordering::Relaxed)
    }

    pub fn agent_mint(
        &self,
        peer: crate::agents::PeerBinding,
        item_ids: Vec<String>,
        ttl_secs: u64,
    ) -> String {
        self.0
            .agent_grants
            .mint(peer, item_ids, ttl_secs, self.agent_generation())
    }

    pub fn verify_agent_token(
        &self,
        token: &str,
    ) -> Result<crate::agents::AgentVerdict, BaluardError> {
        self.0.agent_grants.verify(token, self.agent_generation())
    }

    pub fn agent_live_peers(&self) -> Vec<crate::agents::PeerBinding> {
        self.0.agent_grants.live_peers(self.agent_generation())
    }

    pub fn agent_live_grants(&self) -> Vec<crate::agents::AgentGrantView> {
        self.0
            .agent_grants
            .live_grant_views(self.agent_generation())
    }

    pub fn has_live_agent_grants(&self) -> bool {
        self.0.agent_grants.has_live_grants(self.agent_generation())
    }

    pub fn revoke_agent_grants(&self) {
        self.0.agent_grants.revoke_all();
    }

    pub fn revoke_agent_token(&self, token: &str) -> bool {
        self.0
            .agent_grants
            .revoke_token(token, self.agent_generation())
    }

    pub async fn change_master_password(
        &self,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), RuntimeError> {
        // M1: devkey_ops precedes inner lock so racing hardware-seal ops
        // cannot interleave with the re-seal inside password change.
        let _ops = self.0.devkey_ops.lock().await;
        let (vault_path, vault_id, device_id, kdf_params, root_key) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or(RuntimeError::NotOpened)?;
            if !handle.is_unlocked() {
                return Err(RuntimeError::Locked);
            }
            let root = handle.unlocked().root()?.clone();
            (
                handle.path.clone(),
                handle.vault_id,
                handle.device_id,
                handle.kdf_params.clone(),
                root,
            )
        };
        let old = old_password.to_string();
        let new = new_password.to_string();
        let files_path = vault_path.clone();
        let (new_session_key, new_devkey_seal) = tokio::task::spawn_blocking(move || {
            baluard_core::vault::key_lifecycle::KeyLifecycleView::change_master_password_files(
                &files_path,
                vault_id,
                device_id,
                &kdf_params,
                &root_key,
                &old,
                &new,
            )
        })
        .await
        .map_err(|e| RuntimeError::Internal(format!("password change task: {e}")))??;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or(RuntimeError::NotOpened)?;
        if handle.path != vault_path || handle.device_id != device_id {
            return Err(RuntimeError::VaultSwitched);
        }
        handle
            .keys_mut()
            .apply_master_password_change(new_session_key, new_devkey_seal);
        Ok(())
    }

    /// Replace the vault's recovery phrase (master-password gated in core).
    /// Holds the autosync cycle lock so a background cycle cannot commit
    /// the escrow mid-swap.
    pub async fn rotate_recovery_phrase(&self, old_password: &str) -> Result<String, RuntimeError> {
        let _cycle = self.0.autosync.cycle_lock_guard().await;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or(RuntimeError::NotOpened)?;
        if !handle.is_unlocked() {
            return Err(RuntimeError::Locked);
        }
        let phrase = handle.keys_mut().rotate_recovery_phrase(old_password)?;
        Ok(serde_json::json!({ "phrase": phrase }).to_string())
    }

    /// Unlock using a 32-byte KEK. When `lean` is true (memory-capped
    /// autofill process), skips the sync/sweep tail.
    pub async fn unlock_with_kek(&self, kek: &[u8; 32], lean: bool) -> Result<(), RuntimeError> {
        {
            let guard = self.0.inner.read().await;
            if let Some(ref handle) = *guard
                && handle.is_unlocked()
                && self.0.get_session_token().await.is_some()
            {
                return Ok(());
            }
        }
        let vault_path = self.0.vault_path.clone();
        let kek = zeroize::Zeroizing::new(*kek);
        let new_handle =
            tokio::task::spawn_blocking(move || -> Result<VaultHandle, BaluardError> {
                let mut h = VaultHandle::open(&vault_path)?;
                h.unlock_with_kek(&kek)?;
                Ok(h)
            })
            .await
            .map_err(|e| {
                RuntimeError::Core(BaluardError::from(VaultError::Metadata(format!(
                    "unlock task: {e}"
                ))))
            })??;

        if lean {
            self.0.finish_unlock_session(new_handle).await?;
        } else {
            self.0.finish_unlock(new_handle).await?;
        }
        Ok(())
    }

    pub async fn bridge_write_allowed(&self) -> Result<(), RuntimeError> {
        let device_id = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or(RuntimeError::Locked)?;
            handle.device_id
        };
        let members_dir = self
            .0
            .vault_path
            .join(baluard_core::vault::members::MEMBERS_DIR);
        if !members_dir.exists() {
            return Ok(());
        }
        match baluard_core::vault::members::member_role_for_device(&self.0.vault_path, device_id) {
            Some(role) if role != baluard_core::vault::members::MemberRole::Viewer => Ok(()),
            Some(_) => Err(RuntimeError::PermissionDenied(
                "You have view-only access to this vault. Entries cannot be saved or changed from the browser extension.".into(),
            )),
            None => Err(RuntimeError::PermissionDenied(
                "You do not have permission to save or change entries in this vault.".into(),
            )),
        }
    }

    pub async fn biometric_status(&self) -> Result<String, RuntimeError> {
        let availability = baluard_core::biometric::availability();
        let available = availability == baluard_core::biometric::Availability::Available;
        let enabled = if available {
            let vault_id = self
                .0
                .vault_id_str()
                .await
                .map_err(RuntimeError::Internal)?;
            baluard_core::biometric::is_enabled(&vault_id)
        } else {
            false
        };
        Ok(serde_json::json!({
            "available": available,
            "enabled": enabled,
            "read_gated": baluard_core::biometric::read_gated(),
            "install_hint": if !available {
                baluard_core::biometric::unavailability_hint()
            } else {
                None
            },
        })
        .to_string())
    }

    pub async fn biometric_enable(&self, password: &str) -> Result<String, RuntimeError> {
        let vault_id = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or(RuntimeError::NotOpened)?;
            handle.vault_id.to_string()
        };
        self.verify_master_password(password)
            .await
            .map_err(|_| RuntimeError::WrongPassword)?;
        baluard_core::biometric::enable(&vault_id, password).map_err(RuntimeError::Internal)?;
        Ok(serde_json::json!({
            "enabled": true,
            "read_gated": baluard_core::biometric::read_gated(),
        })
        .to_string())
    }

    pub async fn biometric_disable(&self) -> Result<String, RuntimeError> {
        let vault_id = self
            .0
            .vault_id_str()
            .await
            .map_err(RuntimeError::Internal)?;
        baluard_core::biometric::disable(&vault_id).map_err(RuntimeError::Internal)?;
        Ok(serde_json::json!({"disabled": true}).to_string())
    }

    pub async fn biometric_unlock(&self) -> Result<String, RuntimeError> {
        let vault_id = self
            .0
            .vault_id_str()
            .await
            .map_err(|detail| RuntimeError::QuickUnlock {
                kind: QuickUnlockFailure::Guess,
                detail,
            })?;
        let master_password =
            zeroize::Zeroizing::new(baluard_core::biometric::unlock(&vault_id).map_err(
                |detail| RuntimeError::QuickUnlock {
                    kind: QuickUnlockFailure::Guess,
                    detail,
                },
            )?);
        self.0.unlock(&master_password).await.map_err(|e| {
            let kind = if baluard_core::error::is_password_failure(&e) {
                QuickUnlockFailure::Guess
            } else {
                QuickUnlockFailure::Proven
            };
            RuntimeError::QuickUnlock {
                kind,
                detail: e.to_string(),
            }
        })?;
        Ok(serde_json::json!({"success": true}).to_string())
    }

    pub async fn hw_status(&self) -> Result<String, RuntimeError> {
        use baluard_core::vault::device_privkey::PrivkeyFileKind;
        let vault_path = self.0.vault_path.clone();
        tokio::task::spawn_blocking(move || {
            let disabled = baluard_core::hwkey::kill_switch_active();
            let stores = baluard_core::hwkey::installed_all();
            let mut backends = Vec::with_capacity(stores.len());
            let mut first_available = None;
            let mut first_capability: Option<baluard_core::hwkey::HwCapability> = None;
            for store in &stores {
                let capability = if disabled {
                    baluard_core::hwkey::HwCapability::Unavailable {
                        reason: "disabled".into(),
                    }
                } else {
                    store.probe()
                };
                if first_capability.is_none() {
                    first_capability = Some(capability.clone());
                }
                let (capable, reason) = match capability {
                    baluard_core::hwkey::HwCapability::Available { .. } => {
                        first_available.get_or_insert_with(|| store.backend_id().to_string());
                        (true, serde_json::Value::Null)
                    }
                    baluard_core::hwkey::HwCapability::Unavailable { reason } => {
                        (false, serde_json::Value::String(reason))
                    }
                };
                backends.push(serde_json::json!({
                    "backend": store.backend_id(),
                    "capable": capable,
                    "reason": reason,
                    "interaction": match store.interaction() {
                        baluard_core::hwkey::Interaction::Never => "never",
                        baluard_core::hwkey::Interaction::PerUse => "per-use",
                    },
                }));
            }

            let privkey_path = vault_path.join("meta/device-privkey.json");
            let kind = baluard_core::vault::device_privkey::file_kind(&privkey_path);
            let seal = match kind {
                PrivkeyFileKind::Sealed => "v1",
                PrivkeyFileKind::SealedHw => "v2-hw",
                PrivkeyFileKind::LegacyPlaintext => "legacy",
                PrivkeyFileKind::Damaged => "damaged",
                PrivkeyFileKind::Absent => "absent",
            };
            let sealed_backend = if seal == "v2-hw" {
                std::fs::read(&privkey_path).ok().and_then(|bytes| {
                    baluard_core::vault::device_privkey::hw_backend_of(&bytes).ok()
                })
            } else {
                None
            };
            let current_backend = sealed_backend.or_else(|| first_available.clone());
            let consent_supported = current_backend.as_deref().is_some_and(|backend| {
                stores
                    .iter()
                    .any(|store| store.backend_id() == backend && store.supports_consent())
            });
            let consent = seal == "v2-hw"
                && baluard_core::vault::device_privkey::file_consents(&privkey_path);
            let attestation = baluard_core::vault::device_privkey::hw_attestation_of(&privkey_path)
                .map(|att| att.as_str().to_string());
            let reason = if first_available.is_some() {
                serde_json::Value::Null
            } else {
                let global =
                    first_capability.unwrap_or(baluard_core::hwkey::HwCapability::Unavailable {
                        reason: "no-backend".into(),
                    });
                match global {
                    baluard_core::hwkey::HwCapability::Unavailable { reason } => {
                        serde_json::Value::String(reason)
                    }
                    baluard_core::hwkey::HwCapability::Available { .. } => serde_json::Value::Null,
                }
            };
            Ok(serde_json::json!({
                "capable": first_available.is_some(),
                "reason": reason,
                "backend": current_backend,
                "backends": backends,
                "seal": seal,
                "enabled": seal == "v2-hw",
                "consent_supported": consent_supported,
                "consent": consent,
                "attestation": attestation
            })
            .to_string())
        })
        .await
        .map_err(|e| RuntimeError::Internal(format!("hardware status task: {e}")))?
    }

    pub async fn hw_enable(
        &self,
        consent: bool,
        backend: Option<String>,
    ) -> Result<String, RuntimeError> {
        let _ops = self.0.devkey_ops.lock().await;
        let selected = match backend.as_deref() {
            Some(id) => baluard_core::hwkey::store_for(id),
            None => baluard_core::hwkey::available(),
        }
        .ok_or_else(|| {
            RuntimeError::FeatureDisabled("This device has no usable security chip.".into())
        })?;
        if consent
            && selected.interaction() == baluard_core::hwkey::Interaction::Never
            && !selected.supports_consent()
        {
            return Err(RuntimeError::InvalidInput(
                "This device's security chip cannot require confirmation on each unlock.".into(),
            ));
        }
        let vault_id =
            baluard_core::vault::registry::BaluardMarker::read_from_vault(&self.0.vault_path)
                .map_err(|e| RuntimeError::Internal(format!("read vault marker: {e}")))?
                .map(|m| m.vault_id)
                .ok_or_else(|| RuntimeError::NotFound("vault marker missing".into()))?;
        let vault_path = self.0.vault_path.clone();
        let privkey_path = self.0.vault_path.join("meta/device-privkey.json");
        let (seal, root_key, device_id) = {
            let guard = self.0.inner.read().await;
            let handle = guard
                .as_ref()
                .ok_or_else(|| RuntimeError::Internal("Vault is locked. Unlock first.".into()))?;
            if !handle.is_unlocked() {
                return Err(RuntimeError::Internal(
                    "Vault is locked. Unlock first.".into(),
                ));
            }
            (
                handle.unlocked().devkey_seal.clone(),
                handle.unlocked().root().ok().cloned(),
                handle.device_id,
            )
        };
        let backend_id = selected.backend_id().to_string();
        let task_backend = backend_id.clone();
        let probe_or_attestation = tokio::task::spawn_blocking(
            move || -> Result<Result<Option<String>, String>, BaluardError> {
                if let baluard_core::hwkey::HwCapability::Unavailable { reason } = selected.probe()
                {
                    let msg = if task_backend == "fido2" {
                        format!("Connect a compatible security key. ({reason})")
                    } else {
                        format!("This device has no usable security chip. ({reason})")
                    };
                    return Ok(Err(msg));
                }
                baluard_core::vault::device_privkey::enable_hw_seal_rotating(
                    &vault_path,
                    vault_id,
                    device_id,
                    &seal,
                    root_key.as_ref(),
                    consent,
                    Some(&task_backend),
                )?;
                let attestation =
                    baluard_core::vault::device_privkey::hw_attestation_of(&privkey_path)
                        .map(|att| att.as_str().to_string());
                Ok(Ok(attestation))
            },
        )
        .await
        .map_err(|e| RuntimeError::Internal(format!("hardware seal task: {e}")))?
        .map_err(|e| match &e {
            BaluardError::Vault(VaultError::HardwareUnavailable) => match backend_id.as_str() {
                "fido2" => {
                    RuntimeError::FeatureDisabled("Connect a compatible security key.".into())
                }
                _ => {
                    RuntimeError::FeatureDisabled("This device has no usable security chip.".into())
                }
            },
            _ => RuntimeError::Internal(format!("{e}")),
        })?;
        let attestation = probe_or_attestation.map_err(RuntimeError::Internal)?;
        Ok(
            serde_json::json!({"enabled": true, "backend": backend_id, "attestation": attestation})
                .to_string(),
        )
    }

    pub async fn verify_master_password(&self, master_password: &str) -> Result<(), RuntimeError> {
        let vault_path = self.0.vault_path.clone();
        let password = zeroize::Zeroizing::new(master_password.to_string());
        tokio::task::spawn_blocking(move || {
            baluard_core::vault::canary::verify_master_password_at(&vault_path, &password).map_err(
                |e| match e {
                    BaluardError::Crypto(baluard_core::error::CryptoError::DecryptFailed(m))
                        if m == "master password incorrect" =>
                    {
                        RuntimeError::WrongPassword
                    }
                    other => RuntimeError::Core(other),
                },
            )
        })
        .await
        .map_err(|e| RuntimeError::Internal(format!("verify task: {e}")))?
    }

    pub fn stamp_uv_verification(&self) {
        self.0.uv_verified_at.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );
    }

    pub fn uv_verification_fresh(&self) -> bool {
        let stamped = self.0.uv_verified_at.load(Ordering::Relaxed);
        if stamped == 0 {
            return false;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(stamped) < UV_VERIFICATION_TTL_SECONDS
    }

    pub async fn uv_bridge_claim_allowed(&self, uv: bool) -> Result<(), RuntimeError> {
        if !uv || self.uv_verification_fresh() {
            return Ok(());
        }
        Err(RuntimeError::UvRequired("passkey:uv-required".into()))
    }

    pub async fn hw_disable(&self) -> Result<String, RuntimeError> {
        let _ops = self.0.devkey_ops.lock().await;
        let seal = self
            .0
            .devkey_seal()
            .await
            .ok_or_else(|| RuntimeError::Internal("Vault is locked. Unlock first.".into()))?;
        let privkey_path = self.0.vault_path.join("meta/device-privkey.json");
        let file = std::fs::read(&privkey_path)
            .map_err(|e| RuntimeError::Internal(format!("reading hardware seal: {e}")))?;
        if baluard_core::vault::device_privkey::file_kind(&privkey_path)
            == baluard_core::vault::device_privkey::PrivkeyFileKind::SealedHw
        {
            let backend = baluard_core::vault::device_privkey::hw_backend_of(&file)?;
            if baluard_core::hwkey::store_for(&backend).is_none() {
                return Err(RuntimeError::FeatureDisabled(if backend == "fido2" {
                    "Connect the security key that guards this vault.".into()
                } else {
                    "This device has no usable security chip.".into()
                }));
            }
        } else if baluard_core::hwkey::available().is_none() {
            return Err(RuntimeError::FeatureDisabled(
                "This device has no usable security chip.".into(),
            ));
        }
        let device_id = baluard_core::vault::device_privkey::read_device_id(&self.0.vault_path);
        tokio::task::spawn_blocking(move || {
            baluard_core::vault::device_privkey::disable_hw_seal(&privkey_path, &seal, device_id)
        })
        .await
        .map_err(|e| RuntimeError::Internal(format!("hardware seal task: {e}")))??;
        Ok(serde_json::json!({"enabled": false}).to_string())
    }

    pub async fn hw_set_consent(&self, consent: bool) -> Result<String, RuntimeError> {
        let _ops = self.0.devkey_ops.lock().await;
        let seal = self
            .0
            .devkey_seal()
            .await
            .ok_or_else(|| RuntimeError::Internal("Vault is locked. Unlock first.".into()))?;
        let privkey_path = self.0.vault_path.join("meta/device-privkey.json");
        let file = std::fs::read(&privkey_path)
            .map_err(|e| RuntimeError::Internal(format!("reading hardware seal: {e}")))?;
        if baluard_core::vault::device_privkey::file_kind(&privkey_path)
            == baluard_core::vault::device_privkey::PrivkeyFileKind::SealedHw
        {
            let backend = baluard_core::vault::device_privkey::hw_backend_of(&file)?;
            if baluard_core::hwkey::store_for(&backend).is_none() {
                return Err(RuntimeError::FeatureDisabled(if backend == "fido2" {
                    "Connect the security key that guards this vault.".into()
                } else {
                    "This device has no usable security chip.".into()
                }));
            }
        } else if baluard_core::hwkey::available().is_none() {
            return Err(RuntimeError::FeatureDisabled(
                "This device has no usable security chip.".into(),
            ));
        }
        let device_id = baluard_core::vault::device_privkey::read_device_id(&self.0.vault_path);
        let changed = tokio::task::spawn_blocking(move || {
            baluard_core::vault::device_privkey::set_hw_seal_consent(
                &privkey_path,
                &seal,
                device_id,
                consent,
            )
        })
        .await
        .map_err(|e| RuntimeError::Internal(format!("hardware seal task: {e}")))??;
        Ok(serde_json::json!({"consent": consent, "changed": changed}).to_string())
    }

    pub async fn pin_status(&self) -> Result<String, RuntimeError> {
        let enabled = self.0.pin.lock().await.is_some();
        Ok(serde_json::json!({"enabled": enabled}).to_string())
    }

    pub async fn pin_enable(&self, password: &str, pin: &str) -> Result<String, RuntimeError> {
        crate::pin::validate_pin(pin).map_err(RuntimeError::InvalidInput)?;

        let vault_path = self.0.vault_path.clone();
        let password = password.to_string();
        let (_temp, kek) = tokio::task::spawn_blocking(
            move || -> Result<(VaultHandle, zeroize::Zeroizing<[u8; 32]>), RuntimeError> {
                let mut temp = VaultHandle::open(&vault_path)?;
                temp.unlock(&password)
                    .map_err(|_| RuntimeError::WrongPassword)?;
                let kek = baluard_core::crypto::kdf::derive_kek(&password, &temp.kdf_params)
                    .map_err(|e| RuntimeError::Internal(format!("derive kek: {e}")))?;
                Ok((temp, kek))
            },
        )
        .await
        .map_err(|e| RuntimeError::Internal(format!("verify task: {e}")))??;

        let escrow = crate::pin::PinEscrow::new(kek, pin).map_err(RuntimeError::Internal)?;
        *self.0.pin.lock().await = Some(escrow);
        self.0
            .pin_failures
            .store(0, std::sync::atomic::Ordering::Relaxed);
        Ok(serde_json::json!({"enabled": true}).to_string())
    }

    pub async fn pin_disable(&self) -> Result<String, RuntimeError> {
        *self.0.pin.lock().await = None;
        self.0
            .pin_failures
            .store(0, std::sync::atomic::Ordering::Relaxed);
        Ok(serde_json::json!({"disabled": true}).to_string())
    }

    pub async fn pin_unlock(&self, pin: &str) -> Result<String, RuntimeError> {
        let kek = {
            let mut guard = self.0.pin.lock().await;
            let Some(escrow) = guard.as_ref() else {
                return Err(RuntimeError::QuickUnlock {
                    kind: QuickUnlockFailure::Guess,
                    detail: "PIN Quick Unlock is not enabled for this vault. \
                             Unlock with the master password and re-enable it."
                        .into(),
                });
            };
            match escrow.verify_or_record_failure(pin, &self.0.pin_failures) {
                Ok(kek) => kek,
                Err(msg) if msg == crate::pin::PIN_NUKED_SENTINEL => {
                    *guard = None;
                    return Err(RuntimeError::QuickUnlock {
                        kind: QuickUnlockFailure::Guess,
                        detail: "Too many wrong PINs. PIN Quick Unlock has been disabled — \
                                 use the master password and re-enable PIN to continue."
                            .into(),
                    });
                }
                Err(msg) => {
                    return Err(RuntimeError::QuickUnlock {
                        kind: QuickUnlockFailure::Guess,
                        detail: msg,
                    });
                }
            }
        };

        match self.unlock_with_kek(&kek, false).await {
            Ok(()) => {
                self.0
                    .pin_failures
                    .store(0, std::sync::atomic::Ordering::Relaxed);
                Ok(serde_json::json!({ "success": true }).to_string())
            }
            Err(RuntimeError::Core(e)) if baluard_core::error::is_password_failure(&e) => {
                *self.0.pin.lock().await = None;
                Err(RuntimeError::QuickUnlock {
                    kind: QuickUnlockFailure::Proven,
                    detail: format!(
                        "PIN unlock failed (the saved key is stale, usually because \
                         the master password changed). Re-enable PIN unlock. Underlying error: {e}"
                    ),
                })
            }
            Err(e) => Err(RuntimeError::QuickUnlock {
                kind: QuickUnlockFailure::Proven,
                detail: e.to_string(),
            }),
        }
    }

    pub async fn reprompt_verify(&self, master_password: &str) -> Result<u64, RuntimeError> {
        let gen_before = self.0.session_generation.load(Ordering::Acquire);
        self.verify_master_password(master_password).await?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if self.0.session_generation.load(Ordering::Acquire) == gen_before {
            self.0.reprompt_verified_at.store(now, Ordering::Relaxed);
        }
        Ok(now + crate::state::REPROMPT_WINDOW_SECONDS)
    }
}
