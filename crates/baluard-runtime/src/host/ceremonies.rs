//! Host-level vault ceremonies: registry-backed open, unlock, quick unlock,
//! creation, detach, orphan discard, and local registration.
//!
//! Moving these out of the daemon IPC handler lets both `baluard-daemon` and
//! `baluard-cli` share one implementation of registry invariants, rate-limit
//! accounting, and marker checks.

use std::path::Path;
use std::sync::Arc;

use zeroize::Zeroize;

use super::{SwitchError, SwitchOutcome, VaultHost};
use crate::state::VaultState;

/// Serializes `create_vault` ceremonies so two concurrent creates for one slug
/// cannot both pass the on-disk kdf-params guard.
static CREATE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Outcome of `VaultHost::open_vault`.
#[derive(Debug, Clone)]
pub struct OpenVaultOutcome {
    pub slug: String,
    pub info_json: String,
}

/// Outcome of `VaultHost::unlock_vault`.
#[derive(Debug, Clone)]
pub struct UnlockVaultOutcome {
    pub slug: String,
    pub info_json: String,
    pub session_token: Option<String>,
}

/// Outcome of `VaultHost::biometric_unlock_vault` / `VaultHost::pin_unlock_vault`.
#[derive(Debug, Clone)]
pub struct QuickUnlockOutcome {
    pub slug: String,
    pub body_json: String,
    pub session_token: Option<String>,
}

/// Outcome of `VaultHost::create_vault` / `VaultHost::create_space`.
#[derive(Debug, Clone)]
pub struct CreateVaultOutcome {
    pub slug: String,
    pub body_json: String,
    pub session_token: Option<String>,
}

/// Outcome of `VaultHost::register_local`.
#[derive(Debug, Clone)]
pub struct RegisterLocalOutcome {
    pub slug: String,
    pub vault_id: uuid::Uuid,
}

/// Master password or recovery phrase backing a destructive confirm.
/// The value zeroizes on drop; Debug redacts it.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct DestroyConfirm {
    pub kind: String,
    pub value: zeroize::Zeroizing<String>,
}
impl std::fmt::Debug for DestroyConfirm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DestroyConfirm")
            .field("kind", &self.kind)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Input options for `VaultHost::detach_vault`.
#[derive(Debug, Clone)]
pub struct DetachOptions {
    pub slug: String,
    pub delete_from_disk: bool,
    pub force: bool,
    pub delete_remote: bool,
    pub confirm: Option<DestroyConfirm>,
}

/// Outcome of `VaultHost::detach_vault`.
#[derive(Debug, Clone, serde::Serialize)]
pub struct DetachOutcome {
    pub slug: String,
    pub deleted_from_disk: bool,
    pub path: String,
    pub remote_deleted: bool,
    pub remote_error: Option<String>,
}

enum MarkerCheck {
    Match,
    Mismatch { on_disk: uuid::Uuid },
    Missing,
    Unreadable { error: String },
}

/// Purge the Quick Unlock keychain entry when no remaining registry entry
/// references `vault_id`. Returns any warning messages for callers without a
/// logger (such as the CLI) to surface directly.
pub fn purge_quick_unlock(
    reg: &baluard_core::vault::registry::VaultRegistry,
    vault_id: &uuid::Uuid,
) -> Vec<String> {
    if baluard_core::keyring_disabled() || reg.vaults.values().any(|e| &e.vault_id == vault_id) {
        return Vec::new();
    }
    if let Err(e) = baluard_core::biometric::disable(&vault_id.to_string()) {
        vec![format!(
            "quick-unlock entry for {vault_id} left in the keychain: {e}"
        )]
    } else {
        Vec::new()
    }
}

/// A downloaded (cloned) vault carries no device key until the 24-word recovery
/// phrase enrolls this device.
pub fn cloned_vault_needs_phrase_enroll(path: &Path) -> Option<String> {
    if !path.join("meta/device-privkey.json").exists()
        && !path.join("meta/member-unlock.json").exists()
        && path.join("meta/recovery.json").exists()
    {
        Some(
            "This downloaded vault has no device key on this machine. Unlock with your 24-word recovery phrase to enroll it."
                .to_string(),
        )
    } else {
        None
    }
}

/// Parse `owner/name` from a Git remote URL. Refuses subgroup paths.
pub fn parse_repo_owner_name(url: &str) -> Option<(String, String)> {
    let cleaned = url.strip_suffix(".git").unwrap_or(url);
    let tail = cleaned
        .strip_prefix("https://")
        .or_else(|| cleaned.strip_prefix("http://"))
        .or_else(|| cleaned.strip_prefix("ssh://"))
        .and_then(|rest| rest.split_once('/').map(|(_, t)| t))
        .or_else(|| {
            cleaned
                .strip_prefix("git@")
                .and_then(|rest| rest.split_once(':').map(|(_, t)| t))
        })?;
    let (owner, name) = tail.split_once('/')?;
    if owner.is_empty() || name.is_empty() || name.contains('/') {
        return None;
    }
    Some((owner.to_string(), name.to_string()))
}

/// Delete the provider-side repository a vault syncs to. Idempotent on 404.
pub async fn try_delete_remote_repo(provider_name: &str, remote_url: &str) -> Result<(), String> {
    let provider = baluard_core::providers::types::Provider::all()
        .iter()
        .find(|p| p.to_string() == provider_name)
        .copied()
        .ok_or_else(|| format!("unknown provider '{provider_name}'"))?;
    let (info, tok) = crate::providers::ensure_valid_token(provider)
        .await
        .map_err(|e| format!("token refresh failed for provider '{provider_name}': {e}"))?;
    let prov = baluard_core::providers::provider_for(provider, info.config())
        .map_err(|e| format!("provider init failed: {e}"))?;
    let (owner, name) = parse_repo_owner_name(remote_url).ok_or_else(|| {
        "cannot parse owner/repository from the remote URL; delete the repository manually on the provider"
            .to_string()
    })?;
    match prov.delete_repo(&tok, &owner, &name).await {
        Ok(()) => Ok(()),
        Err(baluard_core::providers::types::ProviderError::RepoNotFound(_)) => Ok(()),
        Err(e) => Err(format!("failed to delete remote repo: {e}")),
    }
}

/// Verify the user's master password or 24-word recovery phrase before a
/// destructive vault or remote-repository action. Rate-limited per vault.
pub fn verify_destroy_confirm(
    vault_path: &Path,
    vault_id: Option<uuid::Uuid>,
    confirm: Option<&DestroyConfirm>,
    require_phrase: bool,
) -> Result<(), String> {
    let Some(c) = confirm else {
        return Err("This destructive operation requires 'confirm': {\"kind\": \"password\"|\"phrase\", \"value\": ...}".to_string());
    };
    let kind = if c.kind == "password" || c.kind == "phrase" {
        c.kind.as_str()
    } else {
        return Err("confirm.kind must be \"password\" or \"phrase\"".to_string());
    };
    if require_phrase && kind != "phrase" {
        return Err(
            "Deleting the remote repository requires the 24-word recovery phrase; the master password cannot authorize it.".to_string(),
        );
    }
    if require_phrase
        && !baluard_core::vault::recovery_kit::kit_exists(vault_path)
            .map_err(|e| format!("cannot inspect the vault's recovery kit: {e}"))?
    {
        return Err(
            "Deleting the remote repository requires the 24-word recovery phrase, but no recovery kit is set up for this vault. Enable the recovery kit in Settings first.".to_string(),
        );
    }
    let value = if c.value.is_empty() {
        return Err(
            "confirm.value must be the master password or the 24-word recovery phrase".to_string(),
        );
    } else {
        c.value.as_str()
    };
    let key = format!(
        "destroy-confirm:{}",
        vault_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| vault_path.display().to_string())
    );
    let permit = crate::rate_limit::claim_vault_attempt(&key)?;
    enum ConfirmVerdict {
        Ok,
        Neutral(String),
        Failure(String),
    }
    let verdict = match kind {
        "password" => {
            match baluard_core::vault::canary::verify_master_password_at(vault_path, value) {
                Ok(()) => ConfirmVerdict::Ok,
                Err(baluard_core::error::BaluardError::Vault(
                    baluard_core::error::VaultError::Metadata(_)
                    | baluard_core::error::VaultError::NotFound(_),
                ))
                | Err(baluard_core::error::BaluardError::Io(_)) => {
                    // Unreadable/missing kdf-params or kek-canary is not a password guess.
                    ConfirmVerdict::Neutral("verification failed".to_string())
                }
                Err(e) => ConfirmVerdict::Failure(e.to_string()),
            }
        }
        "phrase" => match vault_id {
            Some(id) => {
                if !baluard_core::vault::recovery_kit::kit_exists(vault_path).unwrap_or(false) {
                    ConfirmVerdict::Neutral("No recovery kit is set up for this space.".to_string())
                } else {
                    match baluard_core::vault::recovery_kit::recover_root_from_kit(
                        vault_path, id, value,
                    ) {
                        Ok(_root) => ConfirmVerdict::Ok,
                        Err(baluard_core::error::BaluardError::Io(_)) => {
                            ConfirmVerdict::Neutral("recovery kit unreadable".to_string())
                        }
                        Err(e) => ConfirmVerdict::Failure(e.to_string()),
                    }
                }
            }
            None => ConfirmVerdict::Failure(
                "recovery-phrase verification needs the vault id; verify with the master password"
                    .to_string(),
            ),
        },
        other => ConfirmVerdict::Failure(format!(
            "confirm.kind must be \"password\" or \"phrase\" (got \"{other}\")"
        )),
    };
    match verdict {
        ConfirmVerdict::Ok => {
            permit.commit_success();
            Ok(())
        }
        ConfirmVerdict::Neutral(msg) => {
            permit.commit_neutral();
            Err(format!("verification failed: {msg}"))
        }
        ConfirmVerdict::Failure(msg) => {
            permit.commit_failure();
            Err(format!("verification failed: {msg}"))
        }
    }
}

fn extract_slug_from_json(payload: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(payload)
        .ok()
        .and_then(|v| v["slug"].as_str().map(String::from))
        .filter(|s| !s.is_empty())
}

fn discard_orphan_registry_error() -> Option<String> {
    match baluard_core::vault::registry::VaultRegistry::load_locked() {
        Ok(_) => None,
        Err(e) => Some(format!(
            "Cannot read the vault registry, so the folder cannot be safely checked for an active registration. Try again, or remove the folder manually: {e}"
        )),
    }
}

impl VaultHost {
    /// Switch to `slug`, loading and opening it from the registry if it is
    /// currently closed, then touch `last_opened` in the registry outside the
    /// host write lock.
    pub async fn switch_or_open(&self, slug: &str) -> Result<SwitchOutcome, SwitchError> {
        if self.get(slug).await.is_none()
            && let Ok(reg) = baluard_core::vault::registry::VaultRegistry::load_locked()
            && let Some(entry) = reg.get(slug)
        {
            let path = entry.path.clone();
            let state = self
                .get_or_insert_with(slug, move || Arc::new(VaultState::new(path.clone())))
                .await;
            let _ = state.open().await;
        }
        let outcome = self.switch(slug).await?;
        if let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked() {
            reg.touch(&outcome.slug);
            let _ = reg.save_locked();
        }
        Ok(outcome)
    }

    /// Ensure the target vault is loaded in the host map (locked).
    pub async fn open_vault(&self, slug: Option<&str>) -> Result<OpenVaultOutcome, String> {
        let slug = match slug.filter(|s| !s.is_empty()).map(str::to_string) {
            Some(s) => s,
            None => match self.active_slug().await {
                Some(s) => s,
                None => {
                    let reg = baluard_core::vault::registry::VaultRegistry::load_locked().map_err(
                        |_| "vault.open needs a 'slug' or an active vault to open.".to_string(),
                    )?;
                    let mut candidates = Vec::new();
                    if let Some(active) = reg.active()
                        && active.path.exists()
                    {
                        candidates.push(active.slug.clone());
                    }
                    let mut others = Vec::new();
                    for entry in reg.vaults.values() {
                        if Some(&entry.slug) != reg.active().map(|a| &a.slug) && entry.path.exists()
                        {
                            others.push(entry.slug.clone());
                        }
                    }
                    others.sort();
                    candidates.extend(others);
                    candidates.into_iter().next().ok_or_else(|| {
                        "vault.open needs a 'slug' or an active vault to open.".to_string()
                    })?
                }
            },
        };

        let state = if let Some(state) = self.get(&slug).await {
            if let Some(msg) = cloned_vault_needs_phrase_enroll(&state.vault_path) {
                return Err(msg);
            }
            if !state.has_handle().await {
                state.open().await?;
            }
            state
        } else {
            let reg = baluard_core::vault::registry::VaultRegistry::load_locked()
                .map_err(|e| format!("Registry error: {e}"))?;
            let entry = reg
                .get(&slug)
                .ok_or_else(|| format!("Vault '{slug}' not found in registry"))?;
            let path = entry.path.clone();
            if let Some(msg) = cloned_vault_needs_phrase_enroll(&path) {
                return Err(msg);
            }
            let fresh = Arc::new(VaultState::new(path));
            match self.try_insert(slug.clone(), fresh).await {
                Ok(ours) => {
                    if let Err(e) = ours.open().await {
                        self.close_if_same(&slug, &ours).await;
                        return Err(e);
                    }
                    ours
                }
                Err(existing) => {
                    if !existing.has_handle().await {
                        existing.open().await?;
                    }
                    existing
                }
            }
        };

        if self.active_slug().await.is_none() {
            let _ = self.switch(&slug).await;
        }
        let info_json = state.info().await?;
        Ok(OpenVaultOutcome { slug, info_json })
    }

    /// Resolve the vault from the registry, rate-limit, and unlock with the
    /// master password.
    pub async fn unlock_vault(
        &self,
        slug: Option<&str>,
        password: &str,
    ) -> Result<UnlockVaultOutcome, String> {
        let slug = match slug.filter(|s| !s.is_empty()).map(str::to_string) {
            Some(s) => s,
            None => self.active_slug().await.ok_or_else(|| {
                "No active vault and no 'slug' given. Run `baluard unlock --vault <slug>`."
                    .to_string()
            })?,
        };

        let path = {
            let reg = baluard_core::vault::registry::VaultRegistry::load_locked()
                .map_err(|e| format!("Registry error: {e}"))?;
            reg.get(&slug)
                .map(|e| e.path.clone())
                .ok_or_else(|| format!("Vault '{slug}' not found in registry"))?
        };
        if let Some(msg) = cloned_vault_needs_phrase_enroll(&path) {
            return Err(msg);
        }
        let state = self
            .get_or_insert_with(&slug, move || Arc::new(VaultState::new(path)))
            .await;

        let vault_key = state.vault_path.to_string_lossy().into_owned();
        let permit = crate::rate_limit::claim_vault_attempt(&vault_key)?;

        match state.unlock(password).await {
            Ok(()) => {
                permit.commit_success();
                let _ = state.ciphers().purge_old_trash(30).await;
                state.start_cover_timer().await;
                self.log_mlock_budget().await;
                if self.active_slug().await.is_none() {
                    let _ = self.switch(&slug).await;
                }
                let session_token = state.get_session_token().await;
                let info_json = state.info().await?;
                Ok(UnlockVaultOutcome {
                    slug,
                    info_json,
                    session_token,
                })
            }
            Err(e) => {
                if baluard_core::error::is_password_failure(&e) {
                    permit.commit_failure();
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                } else {
                    permit.commit_neutral();
                }
                Err(e.to_string())
            }
        }
    }

    async fn resolve_open_state_for_quick_unlock(
        &self,
        slug: Option<&str>,
    ) -> Result<(String, Arc<VaultState>), String> {
        let slug = match slug.filter(|s| !s.is_empty()).map(str::to_string) {
            Some(s) => s,
            None => self.active_slug().await.ok_or_else(|| {
                "No active vault and no 'slug' given. Run `baluard unlock --vault <slug>`."
                    .to_string()
            })?,
        };
        let state = self.get(&slug).await.ok_or_else(|| {
            format!("Vault '{slug}' is not open in the daemon. Run `baluard unlock --vault {slug}` first.")
        })?;
        Ok((slug, state))
    }

    /// Unlock an already-open vault via Quick Unlock / biometric keyring.
    pub async fn biometric_unlock_vault(
        &self,
        slug: Option<&str>,
    ) -> Result<QuickUnlockOutcome, String> {
        let (slug, state) = self.resolve_open_state_for_quick_unlock(slug).await?;
        let vault_key = state.vault_path.to_string_lossy().into_owned();
        let permit = crate::rate_limit::claim_vault_attempt(&vault_key)?;

        match state.auth().biometric_unlock().await {
            Ok(body_json) => {
                permit.commit_success();
                state.start_cover_timer().await;
                let session_token = state.get_session_token().await;
                Ok(QuickUnlockOutcome {
                    slug,
                    body_json,
                    session_token,
                })
            }
            Err(e) => {
                if e.burns_rate_limit() {
                    permit.commit_failure();
                } else {
                    permit.commit_neutral();
                }
                Err(e.to_string())
            }
        }
    }

    /// Unlock an already-open vault via session PIN.
    pub async fn pin_unlock_vault(
        &self,
        slug: Option<&str>,
        pin: Result<zeroize::Zeroizing<String>, String>,
    ) -> Result<QuickUnlockOutcome, String> {
        let (slug, state) = self.resolve_open_state_for_quick_unlock(slug).await?;
        let vault_key = state.vault_path.to_string_lossy().into_owned();
        let permit = crate::rate_limit::claim_vault_attempt(&vault_key)?;

        let pin = match pin {
            Ok(p) => p,
            Err(msg) => {
                permit.commit_failure();
                return Err(msg);
            }
        };

        match state.auth().pin_unlock(&pin).await {
            Ok(body_json) => {
                permit.commit_success();
                state.start_cover_timer().await;
                let session_token = state.get_session_token().await;
                Ok(QuickUnlockOutcome {
                    slug,
                    body_json,
                    session_token,
                })
            }
            Err(e) => {
                if e.burns_rate_limit() {
                    permit.commit_failure();
                } else {
                    permit.commit_neutral();
                }
                Err(e.to_string())
            }
        }
    }

    /// Create a new vault on disk, insert it into the host map, switch active,
    /// and register it in the vault registry.
    pub async fn create_vault(&self, payload: &str) -> Result<CreateVaultOutcome, String> {
        let _create_guard = CREATE_LOCK.lock().await;
        if payload.is_empty() {
            return Err("Missing vault creation JSON in payload".to_string());
        }
        let slug_hint = extract_slug_from_json(payload);
        let slug = baluard_core::vault::slug::normalize_slug(
            &slug_hint
                .unwrap_or_else(|| format!("vault-{}", &uuid::Uuid::new_v4().to_string()[..8])),
        );
        if let Err(e) = baluard_core::vault::slug::validate_slug(&slug) {
            return Err(format!("Invalid vault slug '{slug}': {e}"));
        }
        let vault_path = baluard_core::paths::vaults_dir().join(&slug);

        let state = Arc::new(VaultState::new(vault_path.clone()));
        let json = state.create_vault(payload).await?;

        if let Err(_existing) = self.try_insert(slug.clone(), state.clone()).await {
            let _ = std::fs::remove_dir_all(&vault_path);
            return Err(format!(
                "A vault '{slug}' is already open in the daemon. \
                 Close it first or pick a different slug."
            ));
        }
        let _ = self.switch(&slug).await;

        let vault_id =
            match baluard_core::vault::registry::BaluardMarker::read_from_vault(&vault_path) {
                Ok(Some(m)) => m.vault_id,
                _ => uuid::Uuid::new_v4(),
            };
        let display_name = serde_json::from_str::<serde_json::Value>(&json)
            .ok()
            .and_then(|v| v["vault_name"].as_str().map(String::from))
            .unwrap_or_else(|| slug.clone());
        let entry = baluard_core::vault::registry::VaultEntry {
            slug: slug.clone(),
            display_name,
            path: vault_path,
            provider: None,
            remote_url: None,
            last_synced: None,
            last_opened: Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            ),
            vault_id,
            merge_opt_in: None,
            merge_ceiling_seen: false,
        };
        match baluard_core::vault::registry::VaultRegistry::load_locked() {
            Ok(mut reg) => {
                if let Err(e) = reg.add(entry) {
                    log::warn!(
                        "[host] vault.create: registry add failed for '{slug}': {e}. \
                         Vault is open in the daemon but not registered."
                    );
                }
                let _ = reg.set_active(&slug);
                if let Err(e) = reg.save_locked() {
                    log::warn!("[host] vault.create: registry save failed: {e}");
                }
            }
            Err(e) => {
                log::warn!(
                    "[host] vault.create: registry load failed: {e}. \
                     Vault is open in the daemon but not registered."
                );
            }
        }

        Ok(CreateVaultOutcome {
            slug,
            body_json: json,
            session_token: state.get_session_token().await,
        })
    }

    /// Create a pair Space through `create_vault` and mark its space flag.
    pub async fn create_space(
        &self,
        name: &str,
        mut payload: serde_json::Value,
    ) -> Result<CreateVaultOutcome, String> {
        let slug = baluard_core::vault::space::space_slug(name);
        payload["slug"] = serde_json::json!(slug);
        let mut rebuilt = payload.to_string();
        let res = self.create_vault(&rebuilt).await;
        rebuilt.zeroize();
        if let Ok(ref outcome) = res {
            let path = baluard_core::paths::vaults_dir().join(&outcome.slug);
            if let Err(e) = baluard_core::vault::space::set_space_flag(&path, true) {
                log::warn!(
                    "[host] space.create: flag write failed for '{}': {e}",
                    outcome.slug
                );
            }
        }
        res
    }

    /// Register an existing local vault directory (must carry a `.baluard` marker).
    pub fn register_local(&self, path: &Path) -> Result<RegisterLocalOutcome, String> {
        register_local_vault(path, None, true)
    }

    /// Detach a vault from the registry, close its host entry, and optionally
    /// delete its local directory and/or remote repository.
    pub async fn detach_vault(&self, opts: DetachOptions) -> Result<DetachOutcome, String> {
        let slug = &opts.slug;
        let peeked = baluard_core::vault::registry::VaultRegistry::load_locked()
            .map_err(|e| format!("Registry load failed: {e}"))?;
        let peeked_entry = peeked
            .get(slug)
            .cloned()
            .ok_or_else(|| format!("Vault '{slug}' is not registered in Baluard"))?;

        let needs_gate =
            opts.delete_remote || (opts.delete_from_disk && peeked_entry.path.exists());
        if needs_gate {
            let confirm = opts.confirm.clone();
            let gate_path = peeked_entry.path.clone();
            let gate_vid = Some(peeked_entry.vault_id);
            let delete_remote = opts.delete_remote;
            tokio::task::spawn_blocking(move || {
                verify_destroy_confirm(&gate_path, gate_vid, confirm.as_ref(), delete_remote)
            })
            .await
            .map_err(|e| format!("verification task failed: {e}"))??;
        }

        let (remote_deleted, remote_error) = if opts.delete_remote {
            match (
                peeked_entry.provider.as_ref(),
                peeked_entry.remote_url.as_ref(),
            ) {
                (Some(provider), Some(url)) => match try_delete_remote_repo(provider, url).await {
                    Ok(()) => (true, None),
                    Err(e) => (false, Some(e)),
                },
                _ => (
                    false,
                    Some("no provider repository is connected to this vault".to_string()),
                ),
            }
        } else {
            (false, None)
        };

        let remote_note = if opts.delete_remote {
            if remote_deleted {
                " The remote repository was deleted.".to_string()
            } else {
                let reason = remote_error
                    .as_deref()
                    .unwrap_or("unknown error")
                    .trim_end_matches('.');
                format!(" The remote repository could NOT be deleted: {reason}.")
            }
        } else {
            String::new()
        };

        let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked()
            .map_err(|e| format!("Registry load failed: {e}"))?;
        let entry = reg
            .remove(slug)
            .ok_or_else(|| format!("Vault '{slug}' is not registered in Baluard"))?;

        if entry.vault_id != peeked_entry.vault_id || entry.path != peeked_entry.path {
            return Err(format!(
                "Vault '{slug}' changed in the registry while the delete was being confirmed; aborting without deleting anything.{remote_note}"
            ));
        }
        reg.save_locked()
            .map_err(|e| format!("Registry save failed: {e}"))?;

        let entry_path = entry.path.clone();
        let entry_vault_id = entry.vault_id;
        // Lock the live state before removing the host entry: background tasks
        // such as the cover-commit timer hold an `Arc<VaultState>` clone, so
        // locking ensures key material is zeroized even if an Arc outlives the map.
        if let Some(state) = self.get(slug).await
            && let Err(e) = state.lock().await
        {
            log::warn!("[host] vaults.detach: could not lock {slug} before close: {e}");
        }
        let _ = self.close(slug).await;

        let mut deleted_from_disk = false;
        if opts.delete_from_disk {
            let path = &entry_path;
            if path.exists() {
                let marker_state =
                    match baluard_core::vault::registry::BaluardMarker::read_from_vault(path) {
                        Ok(Some(m)) if m.vault_id == entry_vault_id => MarkerCheck::Match,
                        Ok(Some(m)) => MarkerCheck::Mismatch {
                            on_disk: m.vault_id,
                        },
                        Ok(None) => MarkerCheck::Missing,
                        Err(e) => MarkerCheck::Unreadable {
                            error: e.to_string(),
                        },
                    };
                match marker_state {
                    MarkerCheck::Match => {}
                    MarkerCheck::Mismatch { on_disk } => {
                        log::warn!(
                            "[host] vaults.detach: refusing to delete {} (on-disk vault_id {on_disk} != registry {entry_vault_id})",
                            path.display()
                        );
                        return Err(format!(
                            "Refusing to delete {}: .baluard marker vault_id does not \
                             match the registry (on disk: {on_disk}, registry: \
                             {entry_vault_id}). This is the one marker state the \
                             `force` flag does not override — the typed-name gate \
                             proves nothing about the directory's actual contents \
                             when the marker positively disagrees with the \
                             registry. To clean up: rename the directory, fix the \
                             .baluard marker inside it, or remove it manually \
                             (e.g. `rm -rf`).{remote_note}",
                            path.display()
                        ));
                    }
                    MarkerCheck::Missing => {
                        if !opts.force {
                            return Err(format!(
                                "Refusing to delete {}: .baluard marker is missing. \
                                 Pass force=true if the caller has already established \
                                 user intent through another gate (typed-name modal, CLI \
                                 slug retyping).{remote_note}",
                                path.display()
                            ));
                        }
                        log::warn!(
                            "[host] vaults.detach: FORCE-deleting {} despite missing \
                             .baluard marker (slug={slug}). Caller confirmed intent via \
                             user-visible gate.",
                            path.display()
                        );
                    }
                    MarkerCheck::Unreadable { error } => {
                        if !opts.force {
                            return Err(format!(
                                "Refusing to delete {}: .baluard marker could not be \
                                 read ({error}). Pass force=true if the caller has \
                                 already established user intent through another gate \
                                 (typed-name modal, CLI slug retyping).{remote_note}",
                                path.display()
                            ));
                        }
                        log::warn!(
                            "[host] vaults.detach: FORCE-deleting {} despite \
                             unreadable .baluard marker (error: {error}, slug={slug}). \
                             Caller confirmed intent via user-visible gate.",
                            path.display()
                        );
                    }
                }
                for w in purge_quick_unlock(&reg, &entry_vault_id) {
                    log::warn!("{w}");
                }
                if let Err(e) = std::fs::remove_dir_all(path) {
                    return Err(format!(
                        "Detached '{slug}' from Baluard, but disk delete failed: {e}{remote_note}"
                    ));
                }
                deleted_from_disk = true;
                log::warn!(
                    "[host] vaults.detach: deleted vault directory {} (slug={slug})",
                    path.display()
                );
            } else {
                for w in purge_quick_unlock(&reg, &entry_vault_id) {
                    log::warn!("{w}");
                }
                deleted_from_disk = true;
                log::info!(
                    "[host] vaults.detach: directory {} already absent (slug={slug})",
                    path.display()
                );
            }
        }

        Ok(DetachOutcome {
            slug: opts.slug,
            deleted_from_disk,
            path: entry_path.to_string_lossy().into_owned(),
            remote_deleted,
            remote_error,
        })
    }

    /// Remove a local vault folder (registered or unregistered orphan) so a
    /// fresh clone can take its place. Returns `true` if removed or detached.
    pub async fn discard_orphan(&self, slug: &str) -> Result<bool, String> {
        if let Err(e) = baluard_core::vault::slug::validate_slug(slug) {
            return Err(format!("Invalid vault slug '{slug}': {e}"));
        }
        if let Some(msg) = discard_orphan_registry_error() {
            return Err(msg);
        }
        let peeked = baluard_core::vault::registry::VaultRegistry::load_locked()
            .map_err(|e| format!("Cannot read the vault registry, so the folder cannot be safely checked for an active registration. Try again, or remove the folder manually: {e}"))?
            .get(slug)
            .cloned();
        let target = match &peeked {
            Some(entry) => entry.path.clone(),
            None => baluard_core::paths::vaults_dir().join(slug),
        };
        if !target.exists() {
            if let Some(entry) = &peeked {
                // Lock the live state before removing the host entry: background
                // tasks such as the cover-commit timer hold an `Arc<VaultState>`
                // clone, so locking ensures key material is zeroized.
                if let Some(state) = self.get(slug).await
                    && let Err(e) = state.lock().await
                {
                    log::warn!("could not lock {slug} before discard: {e}");
                }
                let _ = self.close(slug).await;
                let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked()
                    .map_err(|e| format!("Registry load failed: {e}"))?;
                if reg.remove(slug).is_some() {
                    reg.save_locked()
                        .map_err(|e| format!("Registry save failed: {e}. Nothing was changed."))?;
                    for w in purge_quick_unlock(&reg, &entry.vault_id) {
                        log::warn!("{w}");
                    }
                }
                return Ok(true);
            }
            return Ok(false);
        }
        let marker = baluard_core::vault::registry::BaluardMarker::read_from_vault(&target)
            .map_err(|e| format!("Failed to read the vault marker: {e}"))?
            .ok_or_else(|| {
                "The folder at this path has no .baluard marker, so it may not be a Baluard vault. Remove it manually if it is not needed.".to_string()
            })?;
        if marker.slug != slug {
            return Err(format!(
                "The folder holds vault '{}' and cannot be discarded as '{slug}'.",
                marker.slug
            ));
        }
        if let Some(entry) = &peeked
            && marker.vault_id != entry.vault_id
        {
            return Err(
                "The folder holds a different vault than the one registered under this name. Remove it manually if it is not needed.".to_string(),
            );
        }
        let repeeked = baluard_core::vault::registry::VaultRegistry::load_locked()
            .map_err(|e| format!("Registry load failed: {e}"))?
            .get(slug)
            .cloned();
        match (&peeked, &repeeked) {
            (Some(entry), Some(now))
                if now.vault_id == entry.vault_id && now.path == entry.path => {}
            (None, None) => {}
            (Some(_), _) => {
                return Err(
                    "This vault's registration changed while it was being checked. Try again."
                        .to_string(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "A vault with this name was just registered. Discard it from the vault switcher instead."
                        .to_string(),
                );
            }
        }
        if let Some(entry) = &peeked {
            let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked()
                .map_err(|e| format!("Registry load failed: {e}"))?;
            if reg.remove(slug).is_some() {
                reg.save_locked()
                    .map_err(|e| format!("Registry save failed: {e}. Nothing was changed."))?;
                for w in purge_quick_unlock(&reg, &entry.vault_id) {
                    log::warn!("{w}");
                }
            }
            if let Some(state) = self.get(slug).await
                && let Err(e) = state.lock().await
            {
                log::warn!("could not lock {slug} before discard: {e}");
            }
            let _ = self.close(slug).await;
        }
        let trash = target.with_file_name(format!(
            "{}.trash-{}",
            target.file_name().and_then(|n| n.to_str()).unwrap_or(slug),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        let (doomed, renamed) = match tokio::fs::rename(&target, &trash).await {
            Ok(()) => (trash.clone(), true),
            Err(_) => (target.clone(), false),
        };
        if let Err(e) = tokio::fs::remove_dir_all(&doomed).await {
            let state_note = if renamed || peeked.is_some() {
                "The vault is detached, but"
            } else {
                "Discard failed:"
            };
            return Err(format!(
                "{state_note} the folder could not be fully removed ({e}). Delete {} manually, then download again.",
                doomed.display()
            ));
        }
        log::info!("[host] discard_orphan: removed {}", doomed.display());
        Ok(true)
    }
}

/// Register an existing vault directory in the registry (shared by daemon and CLI).
pub fn register_local_vault(
    raw_path: &Path,
    slug_override: Option<&str>,
    set_active: bool,
) -> Result<RegisterLocalOutcome, String> {
    if !raw_path.is_dir() {
        return Err(format!("Not a directory: {}", raw_path.display()));
    }
    let path = std::fs::canonicalize(raw_path)
        .map_err(|e| format!("Cannot resolve {}: {e}", raw_path.display()))?;

    let marker = baluard_core::vault::registry::BaluardMarker::read_from_vault(&path)
        .map_err(|e| format!("Failed to read .baluard marker: {e}"))?
        .ok_or_else(|| {
            format!(
                "Not a Baluard vault: {} has no .baluard marker.",
                path.display()
            )
        })?;

    let slug = slug_override
        .map(str::to_string)
        .or_else(|| {
            if marker.slug.is_empty() {
                None
            } else {
                Some(marker.slug.clone())
            }
        })
        .unwrap_or_else(|| {
            path.file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "vault".to_string())
        });
    baluard_core::vault::slug::validate_slug(&slug)
        .map_err(|e| format!("Invalid vault slug '{slug}': {e}"))?;

    let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked()
        .map_err(|e| format!("Registry load failed: {e}"))?;
    if reg.exists(&slug) {
        return Err(format!(
            "A vault '{slug}' is already registered. Pick a different --slug or remove the existing entry first."
        ));
    }
    if reg
        .vaults
        .values()
        .any(|v| std::fs::canonicalize(&v.path).map_or_else(|_| v.path == path, |cp| cp == path))
    {
        return Err(
            "This directory is already registered under a different slug. Detach it first: baluard vaults detach <slug>"
                .to_string(),
        );
    }

    let remote_url = std::process::Command::new("git")
        .arg("-C")
        .arg(&path)
        .args(["config", "--get", "remote.origin.url"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|u| !u.is_empty());
    #[cfg(feature = "git-sync")]
    let provider = remote_url
        .as_deref()
        .and_then(crate::sync::infer_provider_from_url);
    #[cfg(not(feature = "git-sync"))]
    let provider = None;

    let now = if set_active {
        Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        )
    } else {
        None
    };

    let entry = baluard_core::vault::registry::VaultEntry {
        slug: slug.clone(),
        display_name: slug.clone(),
        path,
        provider,
        remote_url,
        last_synced: None,
        last_opened: now,
        vault_id: marker.vault_id,
        merge_opt_in: None,
        merge_ceiling_seen: false,
    };
    reg.add(entry)
        .map_err(|e| format!("Registry add failed: {e}"))?;
    if set_active {
        let _ = reg.set_active(&slug);
    }
    reg.save_locked()
        .map_err(|e| format!("Registry save failed: {e}"))?;
    Ok(RegisterLocalOutcome {
        slug,
        vault_id: marker.vault_id,
    })
}

#[cfg(test)]
mod tests {
    use super::parse_repo_owner_name;

    #[test]
    fn parse_repo_owner_name_handles_ssh_and_https() {
        assert_eq!(
            parse_repo_owner_name("git@github.com:alice/vault.git"),
            Some(("alice".into(), "vault".into()))
        );
        assert_eq!(
            parse_repo_owner_name("ssh://git@github.com/alice/vault.git"),
            Some(("alice".into(), "vault".into()))
        );
        assert_eq!(
            parse_repo_owner_name("https://gitlab.com/bob/secrets"),
            Some(("bob".into(), "secrets".into()))
        );
        assert_eq!(
            parse_repo_owner_name("https://codeberg.org/carol/data.git"),
            Some(("carol".into(), "data".into()))
        );
        assert_eq!(
            parse_repo_owner_name("https://git.example.com:8443/dan/proj.git"),
            Some(("dan".into(), "proj".into()))
        );
    }

    #[test]
    fn parse_repo_owner_name_rejects_garbage() {
        assert_eq!(
            parse_repo_owner_name("https://gitlab.com/group/sub/repo.git"),
            None
        );
        assert_eq!(
            parse_repo_owner_name("git@gitlab.com:group/sub/repo.git"),
            None
        );
        assert_eq!(parse_repo_owner_name("not-a-url"), None);
        assert_eq!(parse_repo_owner_name(""), None);
    }
}
