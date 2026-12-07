//! Provider and device orchestration runtime layer.
//!
//! Provides process-global token refresh serialization, device flow polling,
//! PAT connection, repo discovery, cancelable clone with `.baluard` marker check,
//! and pre-unlock device enrollment for mobile and daemon hosts.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, OnceLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex as AsyncMutex;

use baluard_core::device_manager::{DeviceManager, EnrollmentPayload};
use baluard_core::error::{BaluardError, VaultError};
use baluard_core::providers::types::{CollaboratorPermission, CollaboratorStatus, VaultRepo};
use baluard_core::providers::{
    DeviceFlowSession, Provider, ProviderConfig, ProviderInfo, ProviderToken, provider_for,
    revoke_and_disconnect, token,
};
use baluard_core::sync::engine::{CloneProgress, SyncEngine};
use baluard_core::vault::handle::VaultHandle;
use zeroize::Zeroize;

/// Process-global lock map for per-provider token refresh.
pub struct ProviderManager {
    locks: Mutex<HashMap<Provider, Arc<AsyncMutex<()>>>>,
}

static PROVIDER_MANAGER: OnceLock<ProviderManager> = OnceLock::new();

pub fn global_provider_manager() -> &'static ProviderManager {
    PROVIDER_MANAGER.get_or_init(|| ProviderManager {
        locks: Mutex::new(HashMap::new()),
    })
}

impl ProviderManager {
    pub fn lock_for(&self, provider: Provider) -> Arc<AsyncMutex<()>> {
        let mut map = self.locks.lock().unwrap();
        map.entry(provider)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }
}

/// Sweep orphan `*.partial` clone directories in the parent directory of `target_path`.
pub fn sweep_partial_clones(target_path: &Path) {
    if let Some(parent) = target_path.parent()
        && parent.exists()
        && let Ok(entries) = std::fs::read_dir(parent)
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.ends_with(".partial")
            {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
}

/// Start an OAuth RFC8628 device flow session.
pub async fn connect_device_flow(
    provider: Provider,
    config: ProviderConfig,
) -> Result<DeviceFlowSession, BaluardError> {
    let p = provider_for(provider, config)
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
    p.device_flow_start()
        .await
        .map_err(|e| VaultError::Metadata(format!("device flow start: {e}")).into())
}

/// Authenticate using a Personal Access Token (PAT).
pub async fn connect_pat(
    provider: Provider,
    token_str: &str,
    config: ProviderConfig,
) -> Result<ProviderInfo, BaluardError> {
    let p = provider_for(provider, config)
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
    let (pat_token, info) = p
        .authenticate_pat(token_str)
        .await
        .map_err(|e| VaultError::Metadata(format!("PAT auth failed: {e}")))?;

    // Store token in keyring and update providers state
    token::store_token(provider, &info.username, &pat_token)
        .map_err(|e| VaultError::Metadata(format!("storing token: {e}")))?;

    let mut state = token::ProvidersState::load()
        .map_err(|e| VaultError::Metadata(format!("loading state: {e}")))?;
    state.set(info.clone());
    state
        .save()
        .map_err(|e| VaultError::Metadata(format!("saving state: {e}")))?;

    Ok(info)
}

/// Ensure a valid token exists for the given provider, performing refresh under a per-provider lock if needed.
pub async fn ensure_valid_token(
    provider: Provider,
) -> Result<(ProviderInfo, ProviderToken), BaluardError> {
    let lock = global_provider_manager().lock_for(provider);
    let _guard = lock.lock().await;

    let state = token::ProvidersState::load()
        .map_err(|e| VaultError::Metadata(format!("loading providers state: {e}")))?;
    let info = state.get(provider).cloned().ok_or_else(|| {
        BaluardError::from(VaultError::NotFound(format!(
            "provider {provider:?} not connected"
        )))
    })?;

    let tok = token::load_token(provider, &info.username)
        .map_err(|e| VaultError::Metadata(format!("loading token: {e}")))?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    // Check if token is expired or within 60s buffer
    if let Some(exp) = tok.expires_at
        && now + 60 >= exp
    {
        let p = provider_for(provider, info.config())
            .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
        let refreshed_opt = p
            .refresh_token(&tok)
            .await
            .map_err(|e| VaultError::Metadata(format!("token refresh failed: {e}")))?;

        if let Some(refreshed) = refreshed_opt {
            token::store_token(provider, &info.username, &refreshed)
                .map_err(|e| VaultError::Metadata(format!("saving refreshed token: {e}")))?;

            return Ok((info, refreshed));
        } else {
            return Err(VaultError::Metadata(format!(
                "provider {provider:?} token refresh returned no token"
            ))
            .into());
        }
    }

    Ok((info, tok))
}

/// Detect vault repositories owned or accessible by the connected account.
pub async fn detect_vault_repos(provider: Provider) -> Result<Vec<VaultRepo>, BaluardError> {
    let (info, tok) = ensure_valid_token(provider).await?;
    let p = provider_for(provider, info.config())
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;

    p.detect_vault_repos(&tok)
        .await
        .map_err(|e| VaultError::Metadata(format!("detect repos: {e}")).into())
}

/// G16 (mobile parity): point a phone-created vault at its own private
/// Git repo — create-or-reuse the repo, wire the origin remote, commit
/// pending changes, first push, and record sync info in the device
/// registry. Mirrors the daemon's vault.setup_sync arm so a vault born
/// on the phone gains a remote without a desktop; unlike the daemon arm
/// it self-heals a pre-existing repo (create failing with an
/// already-exists shape falls back to the repo's existing clone URL).
#[cfg(feature = "git-sync")]
pub async fn setup_sync_remote(
    vault_path: &Path,
    devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    provider: Provider,
    repo_name: &str,
    clone_url: Option<String>,
    device_id: &str,
) -> Result<String, String> {
    let (info, tok) = ensure_valid_token(provider)
        .await
        .map_err(|e| e.to_string())?;
    let prov = provider_for(provider, info.config()).map_err(|e| format!("provider init: {e}"))?;
    // Own the id: the git work runs in a 'static spawn_blocking closure.
    let device_id = device_id.to_string();

    // Default the repo name from the .baluard marker slug, then the
    // directory name — the same ladder the daemon arm uses.
    let marker_slug = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
        .ok()
        .flatten()
        .map(|m| m.slug);
    let effective_name = baluard_core::vault::slug::normalize_slug(&match repo_name.trim() {
        "" => marker_slug.clone().unwrap_or_else(|| {
            vault_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("vault")
                .to_string()
        }),
        n => n.to_string(),
    });

    let remote_url: String = if let Some(url) = clone_url {
        url
    } else {
        match prov.create_private_repo(&tok, &effective_name).await {
            Ok(r) => r.clone_url,
            Err(e) => {
                let msg = e.to_string();
                // Only a real name-collision signal reuses; a bare "422"
                // also covers plan-quota and invalid-name failures that
                // must surface to the user, not trigger a repo hunt.
                let looks_exists =
                    msg.contains("already exists") || msg.contains("name already exists");
                if !looks_exists {
                    return Err(format!("Failed to create repo: {msg}"));
                }
                // Repo exists from a prior partial attempt — reuse it.
                // Accounts can hold many repos; walk pages until found.
                let mut found: Option<String> = None;
                for page in 1..=10u8 {
                    let repos = prov
                        .list_repos(&tok, page, 100)
                        .await
                        .map_err(|e| format!("Repo exists but listing failed: {e}"))?;
                    if repos.is_empty() {
                        break;
                    }
                    if let Some(r) = repos.iter().find(|r| r.name == effective_name) {
                        found = Some(r.clone_url.clone());
                        break;
                    }
                }
                found.ok_or_else(|| {
                    format!("Repo '{effective_name}' exists but was not found on {provider}")
                })?
            }
        }
    };

    // Init git repo + add remote + commit + push (blocking git ops).
    let git_path = vault_path.to_path_buf();
    let provider_str = provider.to_string();
    let remote_for_block = remote_url.clone();
    let _ = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let engine = SyncEngine::new(&git_path, &device_id, devkey_seal.as_deref());
        let git_repo = match engine.open_repo() {
            Ok(r) => r,
            Err(open_err) => {
                // A .git directory means an existing vault repo: an open
                // failure there is transient (lock contention with another
                // engine) and re-initializing would silently wipe the
                // vault's history, producing a second genesis whose push
                // can never fast-forward over the first incarnation's
                // remote line. Only a vault with no .git at all may init.
                if git_path.join(".git").exists() {
                    return Err(format!(
                        "Git open failed (vault repo already initialized): {open_err}"
                    ));
                }
                engine
                    .init_repo()
                    .map_err(|e| format!("Git init failed: {e}"))?
            }
        };
        let mut added_origin = false;
        if let Ok(existing) = engine.get_remote_url(&git_repo, "origin") {
            if existing != remote_for_block {
                return Err(format!(
                    "Remote 'origin' already set to {existing}; disconnect sync first"
                ));
            }
        } else {
            engine
                .add_remote(&git_repo, "origin", &remote_for_block)
                .map_err(|e| format!("Failed to add remote: {e}"))?;
            added_origin = true;
        }
        let git_result: Result<(), String> = (|| {
            let status = engine
                .status(&git_repo)
                .map_err(|e| format!("Status check failed: {e}"))?;
            if status.is_dirty() {
                engine
                    .commit_all(&git_repo, "")
                    .map_err(|e| format!("Commit failed: {e}"))?;
            }
            // A just-created forge repo can serve phantom or stale refs to the
            // push's own negotiation: the pack lands (or lands on retry) while
            // the call reports non-fast-forward, and the ref view converges
            // seconds later. Retry with a delay, then trust the remote tip over
            // the error — org-journey evidence: every "failed" backup repo was
            // fully populated and converged within a minute.
            let mut push_err: Option<BaluardError> = None;
            for attempt in 0..3u8 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
                match engine.push(&git_repo, "origin") {
                    Ok(()) => {
                        push_err = None;
                        break;
                    }
                    Err(e) => {
                        if engine.remote_head_matches_local(&git_repo, "origin") {
                            eprintln!(
                                "warning: push reported {e} but the remote tip already carries our head; treating the backup as pushed"
                            );
                            push_err = None;
                            break;
                        }
                        push_err = Some(e);
                    }
                }
            }
            if let Some(e) = push_err {
                return Err(format!("First push failed: {e}"));
            }
            Ok(())
        })();
        if let Err(e) = git_result {
            // A stale origin with no registry entry offers no disconnect,
            // trapping the corrected retry behind "already set"; unwind it
            // on any failure past add_remote.
            if added_origin {
                let _ = engine.remove_remote(&git_repo, "origin");
            }
            return Err(e);
        }
        Ok(remote_for_block)
    })
    .await
    .map_err(|e| format!("Task join: {e}"))??;

    // Record sync info in the vault registry. A failure must fail the
    // call: without provider and remote_url recorded, autosync and the
    // disconnect UI silently break. Retrying setup is self-healing (origin
    // already matches; the push is up to date).
    if let Some(slug) = marker_slug {
        let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be loaded: {e}")
        })?;
        if let Some(entry) = reg.get_mut(&slug) {
            entry.provider = Some(provider_str.clone());
            entry.remote_url = Some(remote_url.clone());
            entry.last_synced = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        reg.save_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be updated: {e}")
        })?;
    }

    Ok(serde_json::json!({
        "status": "synced",
        "repo": remote_url,
        "provider": provider_str,
    })
    .to_string())
}

/// Where a member stands in the P8c transport-staging lifecycle.
/// The mapping is the least-privilege rule: nobody gets push until the
/// vault-side approval grants an editor-or-above role.
pub enum SeatStage {
    /// Invited but not yet approved: read-only seat (must clone to introduce).
    Pending,
    /// Approved as a viewer: read-only seat.
    Viewer,
    /// Approved at editor or above: write seat.
    Editor,
}

/// P8c staging rule: pending and viewer = read-only, editor+ = write.
pub fn seat_permission(stage: SeatStage) -> CollaboratorPermission {
    match stage {
        SeatStage::Pending | SeatStage::Viewer => CollaboratorPermission::ReadOnly,
        SeatStage::Editor => CollaboratorPermission::Write,
    }
}

/// Grant (or upgrade) a collaborator seat on the connected provider.
pub async fn add_collaborator(
    provider: Provider,
    owner: &str,
    repo: &str,
    username: &str,
    permission: CollaboratorPermission,
) -> Result<CollaboratorStatus, BaluardError> {
    let (info, tok) = ensure_valid_token(provider).await?;
    let p = provider_for(provider, info.config())
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
    p.add_collaborator(&tok, owner, repo, username, permission)
        .await
        .map_err(|e| VaultError::Metadata(format!("add collaborator: {e}")).into())
}

/// Query the seat state for one username on one repo of the connected provider.
pub async fn collaborator_status(
    provider: Provider,
    owner: &str,
    repo: &str,
    username: &str,
) -> Result<CollaboratorStatus, BaluardError> {
    let (info, tok) = ensure_valid_token(provider).await?;
    let p = provider_for(provider, info.config())
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
    p.collaborator_status(&tok, owner, repo, username)
        .await
        .map_err(|e| VaultError::Metadata(format!("collaborator status: {e}")).into())
}

/// §4.5 `ensure_access_accepted`: surface whether a member actually
/// accepted their seat, and heal an expired invitation — GitHub invites
/// die after 7 days and an expired one reads as `None`, so the healing
/// action is a re-invite with the member's approved permission. Returns
/// the current-or-refreshed status plus whether a re-invite was issued.
/// GitHub ONLY: on GitLab/Codeberg a `None` is ambiguous (never-added,
/// deliberately-struck, or revoked out-of-band — grants there are
/// immediate, there is no pending state), so auto re-adding would
/// resurrect access an admin may have removed by hand. Those providers
/// report `None` and the admin re-invites explicitly.
pub async fn ensure_access_accepted(
    provider: Provider,
    owner: &str,
    repo: &str,
    username: &str,
    permission: CollaboratorPermission,
) -> Result<(CollaboratorStatus, bool), BaluardError> {
    let status = collaborator_status(provider, owner, repo, username).await?;
    match status {
        CollaboratorStatus::Active | CollaboratorStatus::Invited => Ok((status, false)),
        CollaboratorStatus::None if provider == Provider::GitHub => {
            let s = add_collaborator(provider, owner, repo, username, permission).await?;
            Ok((s, true))
        }
        CollaboratorStatus::None => Ok((status, false)),
    }
}

/// Strike a collaborator seat (idempotent). Offboarding pre-flight calls
/// this BEFORE the vault-side rotation commit is pushed.
pub async fn remove_collaborator(
    provider: Provider,
    owner: &str,
    repo: &str,
    username: &str,
) -> Result<(), BaluardError> {
    let (info, tok) = ensure_valid_token(provider).await?;
    let p = provider_for(provider, info.config())
        .map_err(|e| VaultError::Metadata(format!("provider init: {e}")))?;
    p.remove_collaborator(&tok, owner, repo, username)
        .await
        .map_err(|e| VaultError::Metadata(format!("remove collaborator: {e}")).into())
}

/// Clone a remote repository into `local_path` with `.partial` staging and `.baluard` marker verification.
pub fn clone_and_register(
    provider: Option<Provider>,
    clone_url: &str,
    local_path: &Path,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<(), BaluardError> {
    clone_and_register_with_credentials(provider, clone_url, local_path, cancel_flag, None)
}

/// Custom-remote clone: request-time credentials ride the shared callback
/// machinery into the clone and persist into the cloned vault's
/// device-local files after the rename, so the next sync authenticates
/// the same way.
pub fn clone_and_register_with_credentials(
    provider: Option<Provider>,
    clone_url: &str,
    local_path: &Path,
    cancel_flag: Option<Arc<AtomicBool>>,
    creds: Option<baluard_core::sync::credentials::CredentialConfig>,
) -> Result<(), BaluardError> {
    sweep_partial_clones(local_path);

    let partial_path = PathBuf::from(format!("{}.partial", local_path.display()));
    if partial_path.exists() {
        let _ = std::fs::remove_dir_all(&partial_path);
    }

    let progress = Arc::new(Mutex::new(CloneProgress::default()));

    let clone_res = SyncEngine::clone_remote_cancelable(
        clone_url,
        &partial_path,
        provider,
        progress,
        cancel_flag,
        creds.clone(),
    );

    if let Err(e) = clone_res {
        let _ = std::fs::remove_dir_all(&partial_path);
        return Err(e);
    }

    // Verify .baluard marker file inside cloned directory
    let marker_path = partial_path.join(".baluard");
    if !marker_path.exists() {
        let _ = std::fs::remove_dir_all(&partial_path);
        return Err(VaultError::NotFound(
            "repository does not contain a .baluard marker file".into(),
        )
        .into());
    }

    // Never clobber an existing vault directory: if the target holds a
    // .baluard marker it is a real vault and a caller bug got us here.
    if local_path.join(".baluard").exists() {
        let _ = std::fs::remove_dir_all(&partial_path);
        return Err(VaultError::Metadata(
            "clone target already contains a vault; refusing to overwrite".into(),
        )
        .into());
    }

    if local_path.exists() {
        let _ = std::fs::remove_dir_all(local_path);
    }

    std::fs::rename(&partial_path, local_path).map_err(|e| {
        BaluardError::Vault(VaultError::Metadata(format!("renaming partial clone: {e}")))
    })?;

    if let Some(cfg) = creds.as_ref() {
        baluard_core::sync::credentials::persist_in_memory(local_path, cfg)
            .map_err(|e| VaultError::Metadata(format!("persisting credentials: {e}")))?;
    }
    Ok(())
}

/// Custom-remote setup: the repository URL is user-supplied; there is no
/// provider token and no repo creation. Credentials were already stored
/// device-side via apply_custom_credentials and the sync engine's
/// credential chain reads them at transport time. The registry entry
/// carries provider None: forge automation stays manual by design.
#[cfg(feature = "git-sync")]
pub async fn setup_sync_remote_custom(
    vault_path: &Path,
    devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    clone_url: String,
    device_id: &str,
) -> Result<String, String> {
    let git_path = vault_path.to_path_buf();
    let seal = devkey_seal;
    let device_id = device_id.to_string();
    let remote_url = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let mut added_origin = false;
        let engine = SyncEngine::new(&git_path, &device_id, seal.as_deref());
        let git_repo = match engine.open_repo() {
            Ok(r) => r,
            Err(open_err) => {
                if git_path.join(".git").exists() {
                    return Err(format!(
                        "Git open failed (vault repo already initialized): {open_err}"
                    ));
                }
                engine
                    .init_repo()
                    .map_err(|e| format!("Git init failed: {e}"))?
            }
        };
        if let Ok(existing) = engine.get_remote_url(&git_repo, "origin") {
            if existing != clone_url {
                return Err(format!(
                    "Remote 'origin' already set to {existing}; disconnect sync first"
                ));
            }
        } else {
            engine
                .add_remote(&git_repo, "origin", &clone_url)
                .map_err(|e| format!("Failed to add remote: {e}"))?;
            added_origin = true;
        }
        let git_result: Result<(), String> = (|| {
            let status = engine
                .status(&git_repo)
                .map_err(|e| format!("Status check failed: {e}"))?;
            if status.is_dirty() {
                engine
                    .commit_all(&git_repo, "")
                    .map_err(|e| format!("Commit failed: {e}"))?;
            }
            // The same raced-first-push tolerance as the provider path.
            let mut push_err: Option<BaluardError> = None;
            for attempt in 0..3u8 {
                if attempt > 0 {
                    std::thread::sleep(std::time::Duration::from_secs(5));
                }
                match engine.push(&git_repo, "origin") {
                    Ok(()) => {
                        push_err = None;
                        break;
                    }
                    Err(e) => {
                        if engine.remote_head_matches_local(&git_repo, "origin") {
                            push_err = None;
                            break;
                        }
                        push_err = Some(e);
                    }
                }
            }
            if let Some(e) = push_err {
                return Err(format!("First push failed: {e}"));
            }
            Ok(())
        })();
        if let Err(e) = git_result {
            // Same stale-origin trap as the provider path.
            if added_origin {
                let _ = engine.remove_remote(&git_repo, "origin");
            }
            return Err(e);
        }
        Ok(clone_url)
    })
    .await
    .map_err(|e| format!("Task join: {e}"))??;

    let slug = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
        .ok()
        .flatten()
        .map(|m| m.slug);
    if let Some(slug) = slug {
        let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be loaded: {e}")
        })?;
        if let Some(entry) = reg.get_mut(&slug) {
            // Custom remotes carry no provider: seat grants and repo
            // listing are manual by design.
            entry.provider = None;
            entry.remote_url = Some(remote_url.clone());
            entry.last_synced = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        reg.save_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be updated: {e}")
        })?;
    }
    Ok(remote_url)
}

/// Configure a local-folder bare repository as the vault's `origin` remote
/// (ADR 0112), commit any pending worktree state, push, and record in the
/// vault registry.
#[cfg(feature = "git-sync")]
pub async fn setup_sync_remote_folder(
    vault_path: &Path,
    devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    folder_path: &Path,
    device_id: &str,
) -> Result<String, String> {
    if !folder_path.is_absolute() {
        return Err("Folder path must be absolute".to_string());
    }
    let git_path = vault_path.to_path_buf();
    let folder = folder_path.to_path_buf();
    let seal = devkey_seal;
    let device_id = device_id.to_string();
    let slug_hint = baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
        .ok()
        .flatten()
        .map(|m| m.slug)
        .or_else(|| {
            vault_path
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "baluard-vault".to_string());

    let remote_url = tokio::task::spawn_blocking(move || -> Result<String, String> {
        let engine = SyncEngine::new(&git_path, &device_id, seal.as_deref());
        let git_repo = match engine.open_repo() {
            Ok(r) => r,
            Err(open_err) => {
                if git_path.join(".git").exists() {
                    return Err(format!(
                        "Git open failed (vault repo already initialized): {open_err}"
                    ));
                }
                engine
                    .init_repo()
                    .map_err(|e| format!("Git init failed: {e}"))?
            }
        };
        let url = engine
            .add_folder_remote(&git_repo, "origin", &folder, &slug_hint)
            .map_err(|e| format!("Failed to add folder remote: {e}"))?;
        let status = engine
            .status(&git_repo)
            .map_err(|e| format!("Status check failed: {e}"))?;
        if status.is_dirty() {
            engine
                .commit_all(&git_repo, "")
                .map_err(|e| format!("Commit failed: {e}"))?;
        }
        // Keep commit -> pull -> push when joining a folder that already has history.
        let bare_has_commits =
            baluard_core::sync::folder::folder_bare_repo_path(&folder, &slug_hint)
                .ok()
                .and_then(|p| git2::Repository::open_bare(&p).ok())
                .and_then(|r| {
                    r.references()
                        .ok()
                        .and_then(|mut refs| refs.next().transpose().ok().flatten())
                        .map(|_| ())
                })
                .is_some();
        if bare_has_commits {
            engine
                .pull(&git_repo, "origin")
                .map_err(|e| format!("Pull failed: {e}"))?;
        }
        engine
            .push(&git_repo, "origin")
            .map_err(|e| format!("First push failed: {e}"))?;
        Ok(url)
    })
    .await
    .map_err(|e| format!("Task join: {e}"))??;

    if let Ok(Some(marker)) =
        baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
    {
        let mut reg = baluard_core::vault::registry::VaultRegistry::load_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be loaded: {e}")
        })?;
        if let Some(entry) = reg.get_mut(&marker.slug) {
            entry.provider = Some("folder".to_string());
            entry.remote_url = Some(remote_url.clone());
            entry.last_synced = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }
        reg.save_locked().map_err(|e| {
            format!("Sync completed but the vault registry could not be updated: {e}")
        })?;
    }
    Ok(remote_url)
}

/// Disconnect a provider.
pub async fn disconnect(provider: Provider) -> Result<(), BaluardError> {
    revoke_and_disconnect(provider)
        .await
        .map_err(|e| VaultError::Metadata(format!("disconnect failed: {e}")).into())
}

/// Enroll a device into an existing vault pre-unlock using the 24-word recovery phrase.
/// Commit every artifact a phrase enrollment just wrote (roster extension,
/// proof, keywrap, member binding) in ONE signed commit before the caller's
/// unlock can trigger the pull tail. A pull over these uncommitted writes
/// silently discarded the roster extension and poisoned the vault for every
/// peer (2026-11-05 cross-device outage). Best-effort: on failure the
/// enrollment stands and the next commit_all sweeps the files; the
/// dirty-worktree pull guard closes the loss window.
pub fn commit_enrollment_bundle(
    vault_path: &Path,
    device_id: uuid::Uuid,
    devkey_seal: Option<&[u8; 32]>,
) {
    if !vault_path.join(".git").exists() {
        return;
    }
    let engine = baluard_core::sync::engine::SyncEngine::new(
        vault_path,
        &device_id.to_string(),
        devkey_seal,
    );
    let outcome = engine
        .open_repo()
        .and_then(|repo| engine.commit_all(&repo, "vault update").map(|_| ()));
    if let Err(e) = outcome {
        log::warn!("enrollment commit failed (the next sync will carry it): {e}");
    }
}

pub fn enroll_device_pre_unlock(
    vault_path: &Path,
    master_password: &str,
    recovery_phrase: &str,
    device_name: &str,
) -> Result<VaultHandle, BaluardError> {
    let word_count = recovery_phrase.split_whitespace().count();
    if word_count != 24 {
        return Err(VaultError::Corrupt(format!(
            "recovery phrase must be 24 words, got {word_count}"
        ))
        .into());
    }

    let kdf_json = std::fs::read_to_string(vault_path.join("meta/kdf-params.json"))
        .map_err(|e| VaultError::Metadata(format!("reading kdf params: {e}")))?;
    let _kdf_params = baluard_core::crypto::kdf::parse_kdf_params(&kdf_json)?;

    // Policy is NOT read here: settings.enc is unreadable pre-unlock and
    // settings-pub.json does not carry it. Core derives the real policy
    // from settings.enc under the phrase-recovered root key (guessing
    // Personal here would bypass Strict vaults).

    let (x25519_secret, x25519_public) = baluard_core::crypto::hpke_wrap::generate_x25519_keypair();
    let (ed25519_signing, ed25519_verifying) =
        baluard_core::crypto::signature::generate_ed25519_keypair();
    let (hybrid_seed, hybrid_public) = baluard_core::crypto::hpke_wrap::generate_hybrid_keypair();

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
        name: if device_name.is_empty() {
            "Mobile Device".to_string()
        } else {
            device_name.to_string()
        },
        vault_id: None,
        epoch: None,
        registry_version: None,
        hybrid_encryption_public_key: Some(hex::encode(&hybrid_public)),
        pq_signing_public_key: None,
        sig_algo: 0,
    };

    // Prove the master password BEFORE any enrollment write: a mistyped
    // password must not mint ghost devices (roster entries, key files,
    // keystore secrets) that sync to every member. A full unlock cannot
    // run here — a fresh device has no device private key yet — so the
    // proof is the KEK canary alone; no key material is retained.
    {
        let kek = baluard_core::crypto::kdf::derive_kek(master_password, &_kdf_params)
            .map_err(|e| VaultError::Corrupt(format!("kdf: {e}")))?;
        let session_key = baluard_core::crypto::hkdf_derive::derive_session_key(&kek)
            .map_err(|e| VaultError::Corrupt(format!("kdf: {e}")))?;
        let canary = std::fs::read(vault_path.join("meta/kek-canary.enc"))
            .map_err(|e| VaultError::Metadata(format!("reading kek canary: {e}")))?;
        baluard_core::vault::canary::verify_kek_canary(&session_key, &canary)
            .map_err(|_| VaultError::InvalidOperation("master password incorrect".to_string()))?;
        let mut proof = (kek, session_key);
        use zeroize::Zeroize;
        proof.0.zeroize();
        proof.1.zeroize();
    }
    let mut dm = DeviceManager::load_from_vault(vault_path)
        .map_err(|e| VaultError::Metadata(format!("load device manager: {e}")))?;

    let result = dm
        .enroll_with_recovery_phrase(&payload, recovery_phrase, x25519_secret, ed25519_signing)
        .map_err(|e| VaultError::Metadata(format!("enroll failed: {e}")))?;

    let mut privkey_data = serde_json::json!({
        "device_id": result.device_id.to_string(),
        "x25519_private": hex::encode(result.x25519_secret.to_bytes()),
        "ed25519_private": hex::encode(result.ed25519_signing.to_bytes()),
        "hybrid_private": hex::encode(*hybrid_seed),
    });
    drop(hybrid_seed);
    let privkey_path = vault_path.join("meta/device-privkey.json");
    let mut privkey_json_str = serde_json::to_string_pretty(&privkey_data)
        .map_err(|e| VaultError::Corrupt(format!("privkey json: {e}")))?;

    baluard_core::secret_file::write_secret_file(&privkey_path, privkey_json_str.as_bytes())
        .map_err(|e| VaultError::Metadata(format!("write privkey: {e}")))?;

    privkey_json_str.zeroize();
    // The hex private keys live in heap Strings that a plain remove would
    // drop without wiping, so take and zeroize them explicitly.
    if let Some(obj) = privkey_data.as_object_mut() {
        if let Some(serde_json::Value::String(mut hex)) = obj.remove("x25519_private") {
            hex.zeroize();
        }
        if let Some(serde_json::Value::String(mut hex)) = obj.remove("ed25519_private") {
            hex.zeroize();
        }
        if let Some(serde_json::Value::String(mut hex)) = obj.remove("hybrid_private") {
            hex.zeroize();
        }
    }

    let _ = baluard_core::vault::device_privkey::write_device_id(vault_path, result.device_id);

    if let Some(keystore) = baluard_core::vault::creation::get_global_keystore() {
        // The escrow stores only identity metadata (the key hex is
        // stripped above and never reaches the keystore); it is
        // best-effort because the privkey file is already written (it
        // reseals at the unlock below), and every failure logs instead of
        // vanishing.
        match serde_json::to_vec(&privkey_data) {
            Ok(mut privkey_bytes) => {
                if let Err(e) = keystore.store_secret(&result.device_id.to_string(), &privkey_bytes)
                {
                    log::warn!(
                        "device keystore escrow failed for {}: {e}",
                        result.device_id
                    );
                }
                if let Err(e) =
                    keystore.store_secret(&format!("device:{}", result.device_id), &privkey_bytes)
                {
                    log::warn!(
                        "device keystore escrow failed for device:{}: {e}",
                        result.device_id
                    );
                }
                zeroize::Zeroize::zeroize(&mut privkey_bytes);
            }
            Err(e) => {
                log::warn!("device keystore escrow skipped: privkey serialization failed: {e}");
            }
        }
    }

    // The device-privkey file is on disk now, so the enrollment commit can
    // sign. Must land BEFORE the caller's unlock spawns the pull tail.
    commit_enrollment_bundle(vault_path, result.device_id, None);

    let handle = match VaultHandle::open(vault_path).and_then(|mut h| {
        h.unlock(master_password)?;
        Ok(h)
    }) {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&privkey_path);
            return Err(e);
        }
    };
    Ok(handle)
}

// ── Web-OAuth (auth-code + PKCE) callback infrastructure ──
// Shared by the daemon (desktop) and the mobile UniFFI surface. The host
// starts a localhost TCP listener, the client opens the auth URL in a
// browser, the provider redirects to
// http://127.0.0.1:<port>/callback?code=...&state=... and the host
// exchanges the code for a token.
// Used by Codeberg/Forgejo (no device flow). The daemon starts a localhost
// TCP listener, the desktop opens the auth URL in a browser, the provider
// redirects to http://127.0.0.1:<port>/callback?code=...&state=... and the
// daemon exchanges the code for a token.
//
// B1 fix: sessions are keyed by provider (not a single global Option) so a
// concurrent flow for a different provider cannot overwrite another. M4 fix:
// starting a new flow for the SAME provider aborts the prior listener task,
// freeing its port immediately instead of waiting for the 5-min timeout.

struct OAuthSession {
    result: Option<Result<String, String>>, // Ok(username) | Err(msg)
    /// Handle to the callback listener task. Aborted when the same provider
    /// starts a new flow, dropping the listener and closing its port.
    task: Option<tokio::task::JoinHandle<()>>,
}

static OAUTH_SESSIONS: std::sync::LazyLock<
    tokio::sync::Mutex<
        std::collections::HashMap<baluard_core::providers::types::Provider, OAuthSession>,
    >,
> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(std::collections::HashMap::new()));

/// Start a web-OAuth flow: bind a loopback listener, build the auth URL,
/// spawn the callback handler, return the URL for the desktop to open.
pub async fn web_oauth_start(
    provider: baluard_core::providers::types::Provider,
    config: baluard_core::providers::ProviderConfig,
) -> Result<String, String> {
    let prov = baluard_core::providers::provider_for(provider, config.clone())
        .map_err(|e| e.to_string())?;

    // Bind a random loopback port for the callback. RFC 8252 §7.3 says loopback
    // redirects allow any port, so we bind :0 (OS-assigned). Forgejo (via the
    // inherited Gitea behavior, PR go-gitea/gitea#21373) strips the port for
    // loopback URIs of PUBLIC (non-confidential) clients only — the app must be
    // registered public with `http://127.0.0.1/callback` (path exact, no port).
    //
    // TODO(H1, release-gate): source evidence is solid; still verify against
    // codeberg.org with a live login once the project app is registered.
    // docs/dev/git-provider-apps-and-tokens.md §9.6 tracks the gate. Until
    // verified, Codeberg users fall back to PAT.
    // Abort any prior session for this provider before binding so a fixed-port
    // callback listener (Bitbucket) is released before re-binding.
    let old_task = {
        let mut sessions = OAUTH_SESSIONS.lock().await;
        sessions.remove(&provider).and_then(|mut s| s.task.take())
    };
    if let Some(t) = old_task {
        t.abort();
        let _ = t.await;
    }

    let (listener, redirect_uri) =
        if provider == baluard_core::providers::types::Provider::Bitbucket {
            // Bitbucket OAuth clients enforce strict redirect_uri matching (no
            // random loopback port). Bind the fixed Baluard callback port (17991,
            // env-overridable) on loopback and send http://localhost:<port>/callback.
            let fixed_port: u16 = std::env::var("BALUARD_BITBUCKET_CALLBACK_PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .filter(|&p| p > 0)
                .unwrap_or(17991);
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", fixed_port))
                .await
                .map_err(|e| {
                    format!("Failed to bind Bitbucket callback listener on port {fixed_port}: {e}")
                })?;
            let redirect_uri = format!("http://localhost:{fixed_port}/callback");
            (listener, redirect_uri)
        } else {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| format!("Failed to bind callback listener: {e}"))?;
            let port = listener
                .local_addr()
                .map_err(|e| format!("Failed to get listener addr: {e}"))?
                .port();
            let redirect_uri = format!("http://127.0.0.1:{port}/callback");
            (listener, redirect_uri)
        };

    let oauth = prov
        .oauth_start(&redirect_uri)
        .await
        .map_err(|e| format!("oauth_start failed: {e}"))?;

    // Spawn the callback listener (accepts one connection, then exits).
    let verifier = oauth.code_verifier.clone();
    let expected_state = oauth.state.clone();
    let task = tokio::spawn(async move {
        handle_oauth_callback(
            listener,
            provider,
            config,
            verifier,
            expected_state,
            redirect_uri,
        )
        .await;
    });

    // Replace any prior session for this provider: abort its listener (M4) so
    // its port is freed immediately, then record the new one.
    {
        let mut sessions = OAUTH_SESSIONS.lock().await;
        if let Some(mut old) = sessions.insert(
            provider,
            OAuthSession {
                result: None,
                task: Some(task),
            },
        ) && let Some(t) = old.task.take()
        {
            t.abort();
        }
    }

    Ok(oauth.auth_url)
}

/// Accept one HTTP request on the callback listener, extract code+state,
/// exchange for token, store result in the session.
async fn handle_oauth_callback(
    listener: tokio::net::TcpListener,
    provider: baluard_core::providers::types::Provider,
    config: baluard_core::providers::ProviderConfig,
    verifier: String,
    expected_state: String,
    redirect_uri: String,
) {
    use subtle::ConstantTimeEq as _;

    // Allow stray local requests (browser preconnects, /favicon.ico) without
    // aborting the session, bounded by an overall 5-minute deadline and attempt cap.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
    let mut attempts = 0u32;
    let (mut sock, code, state) = loop {
        if attempts >= 16 {
            set_oauth_result(provider, Err("too many non-callback requests".into())).await;
            return;
        }
        attempts += 1;
        let (mut sock, _) = match tokio::time::timeout_at(deadline, listener.accept()).await {
            Ok(Ok(conn)) => conn,
            _ => {
                set_oauth_result(provider, Err("callback timeout".into())).await;
                return;
            }
        };

        // Read the HTTP request until the header terminator (\r\n\r\n). M3: a
        // single read() is not guaranteed to return all data; loop until the
        // terminator appears or we hit the buffer cap.
        let mut buf = vec![0u8; 8192];
        let mut total = 0;
        let mut read_failed = false;
        loop {
            if total >= buf.len() {
                break;
            }
            let n = match tokio::time::timeout(
                std::time::Duration::from_secs(5),
                sock.read(&mut buf[total..]),
            )
            .await
            {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => n,
                _ => {
                    read_failed = true;
                    break;
                }
            };
            total += n;
            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        if read_failed || total == 0 {
            continue;
        }
        let request = String::from_utf8_lossy(&buf[..total]);

        if let Some((code, state)) = parse_callback_query(&request) {
            break (sock, code, state);
        }
        if let Some(reason) = parse_callback_error(&request) {
            let _ = respond_html(&mut sock, "Missing code or state in callback.").await;
            set_oauth_result(provider, Err(reason)).await;
            return;
        }
        // Ignore unrelated browser probes (e.g. /favicon.ico) and wait for the real callback.
        let _ = sock
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await;
    };

    if !bool::from(state.as_bytes().ct_eq(expected_state.as_bytes())) {
        let _ = respond_html(&mut sock, "CSRF state mismatch. Authentication aborted.").await;
        set_oauth_result(provider, Err("CSRF state mismatch".into())).await;
        return;
    }

    // Exchange code for token.
    let prov = match baluard_core::providers::provider_for(provider, config) {
        Ok(p) => p,
        Err(e) => {
            let _ = respond_html(&mut sock, &format!("Provider error: {e}")).await;
            set_oauth_result(provider, Err(e.to_string())).await;
            return;
        }
    };

    match prov.oauth_exchange(&code, &verifier, &redirect_uri).await {
        Ok((token, info)) => {
            if let Err(e) =
                baluard_core::providers::token::store_token(info.provider, &info.username, &token)
            {
                let _ = respond_html(&mut sock, &format!("Keyring error: {e}")).await;
                set_oauth_result(provider, Err(format!("Keyring: {e}"))).await;
                return;
            }
            let mut state_file =
                baluard_core::providers::token::ProvidersState::load().unwrap_or_default();
            state_file.set(info.clone());
            if let Err(e) = state_file.save() {
                let _ = baluard_core::providers::token::delete_token(info.provider, &info.username);
                let _ = respond_html(&mut sock, &format!("State save error: {e}")).await;
                set_oauth_result(provider, Err(format!("State: {e}"))).await;
                return;
            }
            let _ = respond_html(
                &mut sock,
                "Authentication successful! You can close this tab and return to Baluard.",
            )
            .await;
            set_oauth_result(provider, Ok(info.username)).await;
        }
        Err(e) => {
            let _ = respond_html(&mut sock, &format!("Authentication failed: {e}")).await;
            set_oauth_result(provider, Err(e.to_string())).await;
        }
    }
}

/// Poll a web-OAuth session: `{"status":"pending"}`, `{"status":"success",
/// "username":...}`, or `{"status":"error","error":...}`. Shared by the
/// daemon route and the mobile UniFFI surface.
pub async fn web_oauth_status(
    provider: baluard_core::providers::types::Provider,
) -> Result<String, String> {
    let sessions = OAUTH_SESSIONS.lock().await;
    match sessions.get(&provider) {
        Some(s) => match &s.result {
            Some(Ok(username)) => Ok(serde_json::json!({
                "status": "success", "username": username
            })
            .to_string()),
            Some(Err(msg)) => Ok(serde_json::json!({
                "status": "error", "error": msg
            })
            .to_string()),
            None => Ok(serde_json::json!({"status": "pending"}).to_string()),
        },
        None => Err("No web-OAuth session in progress for this provider".into()),
    }
}

/// Escape HTML metacharacters. H2: provider API error bodies may contain
/// <, >, &, ", ' — interpolating them raw into the callback response page is
/// an XSS surface (local-only, but fail closed).
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

async fn respond_html(sock: &mut tokio::net::TcpStream, msg: &str) -> std::io::Result<()> {
    let safe = html_escape(msg);
    let body = format!(
        "<html><body style='font-family:sans-serif;text-align:center;padding:40px'>\
         <h2>{safe}</h2></body></html>"
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    sock.write_all(response.as_bytes()).await
}

async fn set_oauth_result(
    provider: baluard_core::providers::types::Provider,
    result: Result<String, String>,
) {
    let mut sessions = OAUTH_SESSIONS.lock().await;
    if let Some(s) = sessions.get_mut(&provider) {
        s.result = Some(result);
    }
}

/// Parse code + state from a GET request line: `GET /callback?code=X&state=Y HTTP/1.1`.
fn parse_callback_query(request: &str) -> Option<(String, String)> {
    let first_line = request.lines().next()?;
    let path = first_line.split_whitespace().nth(1)?;
    let query = path.split('?').nth(1)?;
    let mut code = None;
    let mut state = None;
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        match kv.next()? {
            "code" => code = kv.next().map(urldecode),
            "state" => state = kv.next().map(urldecode),
            _ => {}
        }
    }
    Some((code?, state?))
}

/// The OAuth error form of a callback: `?error=access_denied&error_description=...`.
/// Returns `error: description` when present, else `None`.
fn parse_callback_error(request: &str) -> Option<String> {
    let first_line = request.lines().next()?;
    let path = first_line.split_whitespace().nth(1)?;
    let query = path.split('?').nth(1)?;
    let mut err = None;
    let mut desc = None;
    for pair in query.split('&') {
        let mut kv = pair.splitn(2, '=');
        match kv.next()? {
            "error" => err = kv.next().map(urldecode),
            "error_description" => desc = kv.next().map(urldecode),
            _ => {}
        }
    }
    Some(match (err?, desc) {
        (e, Some(d)) => format!("{e}: {d}"),
        (e, None) => e,
    })
}

/// Minimal URL-decoder for %XX sequences.
fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(b) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The macOS 0.1.0 field bug: the FIRST oauth_status_web poll, sent while
    // the callback listener is still waiting for the browser, hung forever and
    // the desktop timed out after 30s with a generic error. The poll must
    // always answer "pending" — never deadlock on the session map.
    #[tokio::test]
    async fn web_oauth_status_answers_pending_before_callback() {
        let url = web_oauth_start(Provider::GitHub, ProviderConfig::defaults())
            .await
            .expect("oauth start");
        assert!(url.starts_with("https://github.com/login/oauth"), "{url}");
        let status = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            web_oauth_status(Provider::GitHub),
        )
        .await
        .expect("status poll must not hang before the callback arrives");
        let status = status.expect("status poll should not error");
        assert_eq!(status, "{\"status\":\"pending\"}");
    }

    #[tokio::test]
    async fn test_provider_manager_locks() {
        let mgr = global_provider_manager();
        let lock1 = mgr.lock_for(Provider::GitHub);
        let lock2 = mgr.lock_for(Provider::GitHub);
        assert!(Arc::ptr_eq(&lock1, &lock2));

        let lock_codeberg = mgr.lock_for(Provider::Codeberg);
        assert!(!Arc::ptr_eq(&lock1, &lock_codeberg));

        let lock_bitbucket = mgr.lock_for(Provider::Bitbucket);
        assert!(!Arc::ptr_eq(&lock1, &lock_bitbucket));
        assert!(!Arc::ptr_eq(&lock_codeberg, &lock_bitbucket));
    }

    #[test]
    fn seat_permission_maps_p8c_staging() {
        // Least-privilege: nobody gets push until vault-side approval
        // grants an editor-or-above role.
        assert_eq!(
            seat_permission(SeatStage::Pending),
            CollaboratorPermission::ReadOnly
        );
        assert_eq!(
            seat_permission(SeatStage::Viewer),
            CollaboratorPermission::ReadOnly
        );
        assert_eq!(
            seat_permission(SeatStage::Editor),
            CollaboratorPermission::Write
        );
    }

    #[test]
    fn test_sweep_partial_clones() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target_dir = temp_dir.path().join("vault_repo");
        let partial_dir = temp_dir.path().join("vault_repo.partial");
        std::fs::create_dir_all(&partial_dir).unwrap();
        assert!(partial_dir.exists());

        sweep_partial_clones(&target_dir);
        assert!(!partial_dir.exists());
    }

    /// S1a regression (2026-11-05 outage): the phrase enrollment wrote the
    /// roster extension as an uncommitted worktree edit, and the unlock
    /// tail's fast-forward pull wiped it — the phone then shipped an
    /// enrollment proof without its roster entry and every peer refused
    /// the batch. The enrollment must land as one signed commit before it
    /// returns.
    #[test]
    fn enroll_pre_unlock_commits_the_roster_extension() {
        use baluard_core::sync::engine::SyncEngine;
        use baluard_core::vault::creation::VaultCreator;

        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("v");
        let (_handle, secrets) = VaultCreator::new(&vault, "founder-pw-123", "Founder")
            .kdf_profile(baluard_core::types::KdfProfile::MobileLow)
            .execute()
            .unwrap();
        let phrase = secrets.recovery_phrase.phrase();

        let new_device_id = {
            let handle =
                enroll_device_pre_unlock(&vault, "founder-pw-123", &phrase, "Phone").unwrap();
            handle.device_id
        };

        let engine = SyncEngine::new(&vault, &new_device_id.to_string(), None);
        let repo = engine.open_repo().unwrap();
        let head = repo.head().unwrap().peel_to_commit().unwrap();
        let tree = head.tree().unwrap();
        let devices_entry = tree
            .get_path(std::path::Path::new("meta/devices.json"))
            .unwrap();
        let blob = repo.find_blob(devices_entry.id()).unwrap();
        let roster: serde_json::Value = serde_json::from_slice(blob.content()).unwrap();
        let ids: Vec<String> = roster["devices"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        assert!(
            ids.contains(&new_device_id.to_string()),
            "roster extension missing from HEAD commit: {ids:?}"
        );
        assert!(
            tree.get_path(std::path::Path::new("meta/enrollments"))
                .is_ok(),
            "no enrollment proof in the HEAD commit"
        );
        let worktree = std::fs::read(vault.join("meta/devices.json")).unwrap();
        assert_eq!(
            worktree,
            blob.content(),
            "devices.json differs from HEAD after enroll"
        );
    }

    #[test]
    fn test_clone_and_register_rejects_missing_marker() {
        let temp_dir = tempfile::tempdir().unwrap();
        let target_dir = temp_dir.path().join("vault_repo");

        // Clone non-vault local git repo (no .baluard marker)
        let source_dir = temp_dir.path().join("source_repo");
        let git_repo = git2::Repository::init_opts(
            &source_dir,
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();

        // Create an initial commit in source_repo
        let mut index = git_repo.index().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = git_repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();
        git_repo
            .commit(Some("HEAD"), &sig, &sig, "init", &tree, &[])
            .unwrap();

        let source_url = format!("file://{}", source_dir.display());
        let result = clone_and_register(Some(Provider::GitHub), &source_url, &target_dir, None);

        assert!(result.is_err());
        assert!(!target_dir.exists());
        assert!(!target_dir.with_extension("partial").exists());
    }

    #[tokio::test]
    async fn h11_oauth_callback_ignores_stray_probe_and_accepts_callback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        {
            let mut sessions = OAUTH_SESSIONS.lock().await;
            sessions.insert(
                Provider::GitHub,
                OAuthSession {
                    result: None,
                    task: None,
                },
            );
        }

        let handle = tokio::spawn(handle_oauth_callback(
            listener,
            Provider::GitHub,
            baluard_core::providers::ProviderConfig::default(),
            "verifier".into(),
            "expected-state".into(),
            format!("http://127.0.0.1:{port}/callback"),
        ));

        // 1. Stray favicon probe must get 404 without terminating the OAuth session.
        let mut s1 = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s1.write_all(b"GET /favicon.ico HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut r1 = vec![0u8; 256];
        let n = s1.read(&mut r1).await.unwrap();
        assert!(String::from_utf8_lossy(&r1[..n]).contains("404 Not Found"));

        // 2. Callback with wrong CSRF state fails closed.
        let mut s2 = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        s2.write_all(
            b"GET /callback?code=abc&state=wrong-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        handle.await.unwrap();
        let status = web_oauth_status(Provider::GitHub).await.unwrap();
        assert!(status.contains("CSRF state mismatch"), "got: {status}");

        // 3. Callback with matching CSRF state passes state verification and proceeds to exchange.
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port2 = listener2.local_addr().unwrap().port();
        let dead_port = {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            l.local_addr().unwrap().port()
        };
        {
            let mut sessions = OAUTH_SESSIONS.lock().await;
            sessions.insert(
                Provider::GitHub,
                OAuthSession {
                    result: None,
                    task: None,
                },
            );
        }
        let cfg2 = baluard_core::providers::ProviderConfig {
            client_id: Some("cid".into()),
            instance_url: Some(format!("http://127.0.0.1:{dead_port}")),
            client_secret: Some("csecret".into()),
        };
        let handle2 = tokio::spawn(handle_oauth_callback(
            listener2,
            Provider::GitHub,
            cfg2,
            "verifier".into(),
            "good-state".into(),
            format!("http://127.0.0.1:{port2}/callback"),
        ));
        let mut s3 = tokio::net::TcpStream::connect(("127.0.0.1", port2))
            .await
            .unwrap();
        s3.write_all(
            b"GET /callback?code=abc&state=good-state HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await
        .unwrap();
        handle2.await.unwrap();
        let status2 = web_oauth_status(Provider::GitHub).await.unwrap();
        assert!(
            !status2.contains("CSRF state mismatch"),
            "valid state must pass CSRF check and reach exchange, got: {status2}"
        );
    }
}
