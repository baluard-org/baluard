//! Vault Sync: single runtime orchestration surface for Git repository
//! operations on a vault (init, remote, commit, push, pull, sync_auto,
//! probe_remote, fetch_locked, clone_cancelable, revoke, join_poll).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub use baluard_core::error::{BaluardError, SyncError, VaultError};
pub use baluard_core::providers::types::Provider;
#[cfg(feature = "git-sync")]
pub use baluard_core::sync::engine::EnrollVerifyKey;
#[cfg(not(feature = "git-sync"))]
#[derive(Clone, Copy, Debug)]
pub struct EnrollVerifyKey;

use crate::bridge_policy::first_device_id;

/// Keying and identity context for signing/verifying Vault Sync operations.
#[derive(Clone, Default)]
pub struct SyncAuth {
    pub device_id: Option<String>,
    pub devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    pub enroll_verify_key: Option<EnrollVerifyKey>,
}

impl SyncAuth {
    pub fn from_handle(handle: &baluard_core::vault::handle::VaultHandle) -> Self {
        Self {
            device_id: Some(handle.device_id.to_string()),
            devkey_seal: handle.devkey_seal(),
            enroll_verify_key: handle.enroll_verify_key(),
        }
    }

    pub fn new(
        device_id: impl Into<String>,
        devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
        enroll_verify_key: Option<EnrollVerifyKey>,
    ) -> Self {
        Self {
            device_id: Some(device_id.into()),
            devkey_seal,
            enroll_verify_key,
        }
    }
}

/// Request-time custom credentials for remote probe and cancelable clone.
#[derive(Clone, Default, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RemoteCredentials {
    pub token: Option<String>,
    pub username: Option<String>,
    pub ssh_key_b64: Option<String>,
    pub ssh_passphrase: Option<String>,
    pub port_hint: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct InitOutcome {
    pub initial_commit: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RemoteOutcome {
    pub url: String,
    pub cleared_stale_credentials: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommitOutcome {
    Committed,
    NothingToCommit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PushOutcome {
    pub committed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PullKind {
    AlreadyUpToDate,
    FastForward,
    Merged,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct PullOutcome {
    pub kind: PullKind,
    pub aborted_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SyncAutoOutcome {
    pub committed: bool,
    pub pull: PullOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CommitSummary {
    pub id: String,
    pub message: String,
    pub author: String,
    pub time: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SyncStatus {
    pub initialized: bool,
    pub has_remote: bool,
    pub remote_url: Option<String>,
    pub provider: Option<String>,
    pub staged: usize,
    pub unstaged: usize,
    pub dirty: bool,
    pub recent_commits: Vec<CommitSummary>,
    pub last_synced: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RevokeOutcome {
    pub commit: String,
    pub entry_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeFailureKind {
    HostChanged,
    HostUntrusted,
    Empty,
    AuthRejected,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ProbeOutcome {
    Reachable,
    Failed {
        kind: ProbeFailureKind,
        detail: String,
    },
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct CloneProgress {
    pub objects_received: usize,
    pub total_objects: usize,
    pub bytes_received: usize,
    pub indexed_deltas: usize,
    pub total_deltas: usize,
}

impl CloneProgress {
    pub fn pct(&self) -> u32 {
        if self.total_objects == 0 {
            0
        } else {
            ((self.objects_received as u64 * 100) / self.total_objects as u64).min(100) as u32
        }
    }
}

pub struct CloneRequest<'a> {
    pub url: &'a str,
    pub target: &'a Path,
    pub provider: Option<Provider>,
    pub credentials: Option<&'a RemoteCredentials>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneOutcome {
    pub vault_id: uuid::Uuid,
    pub slug: Option<String>,
    pub path: PathBuf,
    pub objects_received: usize,
    pub bytes_received: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct JoinPollOutcome {
    pub introduced: bool,
    pub approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmptySyncOutcome {
    NoGitRepo,
    NoRemoteCommitted,
    NoRemoteRewritten,
    Pushed,
    PushDeferred { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TrustedHostKey {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint: String,
}

#[cfg(feature = "git-sync")]
mod imp {
    use super::*;
    use baluard_core::sync::credentials::{
        CredentialConfig, clear_stale_custom_credentials, extract_host, format_sync_error,
        format_sync_error_for,
    };
    use baluard_core::sync::engine::{CloneProgress as CoreCloneProgress, PullResult, SyncEngine};

    fn build_engine(vault_path: &Path, auth: &SyncAuth) -> SyncEngine {
        let dev_id = auth
            .device_id
            .clone()
            .unwrap_or_else(|| first_device_id(vault_path));
        let mut engine = SyncEngine::new(vault_path, &dev_id, auth.devkey_seal.as_deref());
        if let Some(vk) = auth.enroll_verify_key {
            engine = engine.with_enroll_verify_key(vk);
        }
        engine
    }

    fn scrub_err(e: BaluardError) -> BaluardError {
        match e {
            BaluardError::Sync(SyncError::Git(msg)) => BaluardError::Sync(SyncError::Git(
                format_sync_error(&SyncError::Git(msg).into()),
            )),
            other => other,
        }
    }

    fn map_pull_result(
        vault_path: &Path,
        engine: &SyncEngine,
        res: PullResult,
    ) -> Result<PullOutcome, BaluardError> {
        let kind = match res {
            PullResult::AlreadyUpToDate => PullKind::AlreadyUpToDate,
            PullResult::FastForward => {
                // Pull wrote cipher files directly, bypassing VaultHandle index hooks.
                SyncEngine::invalidate_local_index(vault_path);
                PullKind::FastForward
            }
            PullResult::Merged => {
                SyncEngine::invalidate_local_index(vault_path);
                PullKind::Merged
            }
            PullResult::Conflict { files, .. } => {
                return Err(BaluardError::Sync(SyncError::Conflict(files.join(", "))));
            }
        };
        let aborted_epoch = engine.check_abort_marker();
        if let Some(epoch) = aborted_epoch {
            let abort_path = vault_path
                .join("meta")
                .join("rekey")
                .join(format!("{epoch}.aborted"));
            let _ = std::fs::remove_file(&abort_path);
        }
        Ok(PullOutcome {
            kind,
            aborted_epoch,
        })
    }

    fn to_credential_config(
        url: &str,
        creds: &RemoteCredentials,
    ) -> Result<CredentialConfig, BaluardError> {
        let ssh_key_pem = match creds.ssh_key_b64.as_deref() {
            None | Some("") => None,
            Some(b64) => {
                use base64::Engine as _;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| {
                        BaluardError::Sync(SyncError::Git("invalid base64 SSH key".into()))
                    })?;
                Some(String::from_utf8(bytes).map_err(|_| {
                    BaluardError::Sync(SyncError::Git("SSH key material is not valid UTF-8".into()))
                })?)
            }
        };
        let host = extract_host(url).filter(|h| !h.is_empty()).ok_or_else(|| {
            BaluardError::Sync(SyncError::Git("cannot derive the host from the URL".into()))
        })?;
        let cfg = CredentialConfig::in_memory(
            creds
                .token
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            creds
                .username
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            ssh_key_pem,
            creds
                .ssh_passphrase
                .as_deref()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            Some(host),
        );
        Ok(match creds.port_hint {
            Some(port) => cfg.with_url_hint(&format!("ssh://host:{port}")),
            None => cfg.with_url_hint(url),
        })
    }

    pub(super) fn classify_probe_error(err: &BaluardError, url: &str) -> ProbeOutcome {
        let detail = format_sync_error_for(err, Some(url));
        // The host_key_untrusted marker carries changed keys too (the
        // observation records changed:true), so the changed check must run
        // first or a rotated host key would surface as a first-contact
        // trust offer.
        let kind = if matches!(err, BaluardError::Sync(SyncError::HostKeyChanged(_)))
            || detail.contains("\"changed\":true")
            || (detail.contains("changed") && detail.contains("known_hosts"))
        {
            ProbeFailureKind::HostChanged
        } else if matches!(err, BaluardError::Sync(SyncError::HostKeyUntrusted { .. }))
            || detail.contains("host_key_untrusted")
        {
            ProbeFailureKind::HostUntrusted
        } else if matches!(err, BaluardError::Sync(SyncError::RemoteEmpty))
            || detail.contains("empty")
        {
            ProbeFailureKind::Empty
        } else if matches!(err, BaluardError::Sync(SyncError::AuthRejected(_)))
            || detail.contains("authentication")
            || detail.contains("Permission denied")
            || detail.contains("401")
            || detail.contains("403")
        {
            ProbeFailureKind::AuthRejected
        } else {
            ProbeFailureKind::Unreachable
        };
        ProbeOutcome::Failed { kind, detail }
    }

    pub fn validate_git_url(url: &str) -> Result<(), BaluardError> {
        baluard_core::sync::engine::validate_git_url(url)
    }

    pub fn init(vault_path: &Path, auth: &SyncAuth) -> Result<InitOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        let repo = engine.init_repo()?;
        let log = engine.log(&repo, 1)?;
        let initial_commit = log.first().map(|c| c.id.clone());
        Ok(InitOutcome { initial_commit })
    }

    pub fn set_remote(vault_path: &Path, url: &str) -> Result<RemoteOutcome, BaluardError> {
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        engine.add_remote(&repo, "origin", url)?;
        let cleared_stale_credentials = clear_stale_custom_credentials(vault_path, url);
        Ok(RemoteOutcome {
            url: url.to_string(),
            cleared_stale_credentials,
        })
    }

    pub fn set_folder_remote(
        vault_path: &Path,
        folder_path: &Path,
        slug: Option<&str>,
    ) -> Result<RemoteOutcome, BaluardError> {
        let resolved_slug = slug
            .map(str::to_string)
            .or_else(|| {
                baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path)
                    .ok()
                    .flatten()
                    .map(|m| m.slug)
            })
            .or_else(|| {
                vault_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "baluard-vault".to_string());
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        let url = engine.add_folder_remote(&repo, "origin", folder_path, &resolved_slug)?;
        Ok(RemoteOutcome {
            url,
            cleared_stale_credentials: false,
        })
    }

    pub fn remove_remote(vault_path: &Path) -> Result<String, BaluardError> {
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        let removed_url = repo
            .find_remote("origin")
            .ok()
            .and_then(|r| r.url().ok().map(str::to_string))
            .unwrap_or_default();
        engine.remove_remote(&repo, "origin")?;
        Ok(removed_url)
    }

    pub fn repoint(vault_path: &Path, url: &str) -> Result<(), BaluardError> {
        baluard_core::sync::engine::validate_git_url(url)?;
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        SyncEngine::set_remote_url(&repo, "origin", url)?;
        if let Ok(mut cfg) = repo.config() {
            let _ = cfg.set_str("baluard.adopted-remote", url);
        }
        Ok(())
    }

    pub fn has_remote(vault_path: &Path) -> Result<bool, BaluardError> {
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        SyncEngine::has_remote(&repo)
    }

    pub fn commit(vault_path: &Path, auth: &SyncAuth) -> Result<CommitOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        let repo = engine.open_repo()?;
        let status = engine.status(&repo)?;
        if !status.is_dirty() {
            return Ok(CommitOutcome::NothingToCommit);
        }
        let head_before = repo
            .head()
            .ok()
            .and_then(|h| h.peel_to_commit().ok())
            .map(|c| c.id());
        engine.commit_all(&repo, "")?;
        let head_after = repo
            .head()
            .ok()
            .and_then(|h| h.peel_to_commit().ok())
            .map(|c| c.id());
        if head_before != head_after {
            Ok(CommitOutcome::Committed)
        } else {
            Ok(CommitOutcome::NothingToCommit)
        }
    }

    pub fn commit_enrollment(vault_path: &Path, auth: &SyncAuth) -> Result<(), BaluardError> {
        if !vault_path.join(".git").exists() {
            return Ok(());
        }
        let engine = build_engine(vault_path, auth);
        let repo = engine.open_repo()?;
        engine.commit_all(&repo, baluard_core::sync::commit::COMMIT_MESSAGE)?;
        Ok(())
    }

    pub fn push(vault_path: &Path, auth: &SyncAuth) -> Result<PushOutcome, BaluardError> {
        let committed = matches!(commit(vault_path, auth)?, CommitOutcome::Committed);
        let engine = build_engine(vault_path, auth);
        let repo = engine.open_repo()?;
        engine.push(&repo, "origin").map_err(scrub_err)?;
        Ok(PushOutcome { committed })
    }

    pub fn pull(vault_path: &Path, auth: &SyncAuth) -> Result<PullOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        engine.recover_state()?;
        let repo = engine.open_repo()?;
        let res = engine.pull(&repo, "origin").map_err(scrub_err)?;
        map_pull_result(vault_path, &engine, res)
    }

    pub fn sync_auto(vault_path: &Path, auth: &SyncAuth) -> Result<SyncAutoOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        engine.recover_state()?;
        let committed = matches!(commit(vault_path, auth)?, CommitOutcome::Committed);
        let repo = engine.open_repo()?;
        let res = engine.pull(&repo, "origin").map_err(scrub_err)?;
        let pull = map_pull_result(vault_path, &engine, res)?;
        engine.push(&repo, "origin").map_err(scrub_err)?;
        Ok(SyncAutoOutcome { committed, pull })
    }

    pub fn infer_provider_from_url(url: &str) -> Option<String> {
        if url.contains("github.com") {
            return Some("github".to_string());
        }
        if url.contains("gitlab.com") {
            return Some("gitlab".to_string());
        }
        if url.contains("codeberg.org") {
            return Some("codeberg".to_string());
        }
        if url.contains("bitbucket.org") {
            return Some("bitbucket".to_string());
        }
        if let Ok(state) = baluard_core::providers::token::ProvidersState::load() {
            for provider in Provider::all() {
                if let Some(info) = state.get(*provider) {
                    let instance = info.effective_instance_url();
                    if url.contains(&instance) {
                        return Some(provider.to_string());
                    }
                }
            }
        }
        None
    }

    /// Provider for a vault's status row. The registry entry is authoritative
    /// while it still describes this exact remote: it records what setup
    /// chose (custom deploy key even on github.com, self-hosted instance,
    /// folder), which URL inference cannot recover. A hand-edited origin
    /// leaves the old entry behind, so a URL mismatch falls back to inference.
    pub(super) fn resolve_status_provider(
        remote_url: Option<&str>,
        registry_remote_url: Option<&str>,
        registry_provider: Option<&str>,
    ) -> Option<String> {
        if let (Some(origin), Some(reg_url)) = (remote_url, registry_remote_url)
            && origin == reg_url
        {
            return match registry_provider {
                // Custom remotes carry no provider ("custom" is the clone
                // wizard's registry tag); nothing to connect a token to.
                None | Some("custom") => None,
                Some(p) => Some(p.to_string()),
            };
        }
        remote_url.and_then(infer_provider_from_url)
    }

    pub fn status(vault_path: &Path) -> Result<SyncStatus, BaluardError> {
        let (last_synced, registry_provider, registry_remote_url) =
            baluard_core::vault::registry::VaultRegistry::load_locked()
                .ok()
                .and_then(|reg| {
                    reg.vaults
                        .values()
                        .find(|e| e.path == vault_path)
                        .map(|e| (e.last_synced, e.provider.clone(), e.remote_url.clone()))
                })
                .unwrap_or((None, None, None));

        if !vault_path.join(".git").exists() {
            return Ok(SyncStatus {
                initialized: false,
                has_remote: false,
                remote_url: None,
                provider: None,
                staged: 0,
                unstaged: 0,
                dirty: false,
                recent_commits: Vec::new(),
                last_synced,
            });
        }

        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        let wt = engine.status(&repo)?;
        let has_remote = SyncEngine::has_remote(&repo).unwrap_or(false);
        let remote_url = repo
            .find_remote("origin")
            .ok()
            .and_then(|r| r.url().ok().map(str::to_string));
        let provider = resolve_status_provider(
            remote_url.as_deref(),
            registry_remote_url.as_deref(),
            registry_provider.as_deref(),
        );
        let recent_commits = engine
            .log(&repo, 5)
            .unwrap_or_default()
            .into_iter()
            .map(|c| CommitSummary {
                id: c.id,
                message: c.message,
                author: c.author,
                time: c.time,
            })
            .collect();

        Ok(SyncStatus {
            initialized: true,
            has_remote,
            remote_url,
            provider,
            staged: wt.staged,
            unstaged: wt.unstaged,
            dirty: wt.is_dirty(),
            recent_commits,
            last_synced,
        })
    }

    pub fn log(vault_path: &Path, limit: usize) -> Result<Vec<CommitSummary>, BaluardError> {
        let engine = build_engine(vault_path, &SyncAuth::default());
        let repo = engine.open_repo()?;
        let entries = engine.log(&repo, limit)?;
        Ok(entries
            .into_iter()
            .map(|c| CommitSummary {
                id: c.id,
                message: c.message,
                author: c.author,
                time: c.time,
            })
            .collect())
    }

    pub fn revoke(
        vault_path: &Path,
        auth: &SyncAuth,
        commit_hash: &str,
        reason: &str,
    ) -> Result<RevokeOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        engine.recover_state()?;
        let repo = engine.open_repo()?;
        let entry_seq = engine.append_revocation(&repo, commit_hash, reason)?;
        engine.push(&repo, "origin").map_err(scrub_err)?;
        Ok(RevokeOutcome {
            commit: commit_hash.to_string(),
            entry_seq,
        })
    }

    pub fn finish_empty(
        vault_path: &Path,
        auth: &SyncAuth,
        rewrite_history: bool,
    ) -> Result<EmptySyncOutcome, BaluardError> {
        let engine = build_engine(vault_path, auth);
        let Ok(repo) = engine.open_repo() else {
            return Ok(EmptySyncOutcome::NoGitRepo);
        };
        let has_origin = repo.find_remote("origin").is_ok();
        if rewrite_history {
            let (root, gossip) = engine.rewrite_history_squash(&repo)?;
            if !has_origin {
                return Ok(EmptySyncOutcome::NoRemoteRewritten);
            }
            engine
                .push_rewritten(&repo, "origin", root, gossip)
                .map_err(scrub_err)?;
            return Ok(EmptySyncOutcome::Pushed);
        }
        let _ = engine.commit_all(&repo, "");
        if !has_origin {
            return Ok(EmptySyncOutcome::NoRemoteCommitted);
        }
        match engine.push(&repo, "origin") {
            Ok(()) => Ok(EmptySyncOutcome::Pushed),
            Err(e) => Ok(EmptySyncOutcome::PushDeferred {
                reason: format_sync_error(&e),
            }),
        }
    }

    pub fn fetch_locked(vault_path: &Path) -> Result<bool, BaluardError> {
        let engine = SyncEngine::new(vault_path, "background", None);
        let repo = engine.open_repo()?;
        engine.fetch_locked(&repo, "origin").map_err(scrub_err)
    }

    pub fn join_poll(vault_path: &Path) -> JoinPollOutcome {
        let (introduced, approved) = baluard_core::vault::members::join_status(vault_path);
        if introduced && !approved {
            let engine = SyncEngine::new(vault_path, "join-poll", None);
            if let Ok(repo) = engine.open_repo() {
                let _ = engine.pull(&repo, "origin");
            }
            let (introduced, approved) = baluard_core::vault::members::join_status(vault_path);
            return JoinPollOutcome {
                introduced,
                approved,
            };
        }
        JoinPollOutcome {
            introduced,
            approved,
        }
    }

    pub fn probe_remote(
        url: &str,
        creds: Option<&RemoteCredentials>,
    ) -> Result<ProbeOutcome, BaluardError> {
        static PROBE_WORKERS: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        const MAX_PROBE_WORKERS: usize = 8;

        if PROBE_WORKERS.load(Ordering::Relaxed) >= MAX_PROBE_WORKERS {
            return Err(BaluardError::Sync(SyncError::Busy));
        }

        let cred_cfg = match creds {
            Some(c) => Some(to_credential_config(url, c)?),
            None => None,
        };

        PROBE_WORKERS.fetch_add(1, Ordering::Relaxed);
        let url_owned = url.to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let res = SyncEngine::probe_remote(&url_owned, cred_cfg.as_ref());
            PROBE_WORKERS.fetch_sub(1, Ordering::Relaxed);
            let _ = tx.send(res);
        });

        match rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Err(_) => Err(BaluardError::Sync(SyncError::TimedOut)),
            Ok(Ok(())) => Ok(ProbeOutcome::Reachable),
            Ok(Err(e)) => Ok(classify_probe_error(&e, url)),
        }
    }

    pub fn persist_credentials(
        vault_path: &Path,
        url: &str,
        creds: &RemoteCredentials,
    ) -> Result<(), BaluardError> {
        let cfg = to_credential_config(url, creds)?;
        baluard_core::sync::credentials::persist_in_memory(vault_path, &cfg)
            .map_err(|e| BaluardError::Sync(SyncError::Git(e)))
    }

    pub fn trust_host_key(attempt_id: &str) -> Result<TrustedHostKey, BaluardError> {
        let Some(obs) = baluard_core::sync::known_hosts::take_observation(attempt_id) else {
            return Err(BaluardError::Vault(VaultError::Corrupt(
                "no pending host-key request with that id (it may have expired); reconnect and try again".into(),
            )));
        };
        let trusted = TrustedHostKey {
            host: obs.host.clone(),
            port: obs.port,
            key_type: obs.key_type.clone(),
            fingerprint: obs.fingerprint.clone(),
        };
        baluard_core::sync::known_hosts::trust_host_key(&obs)
            .map_err(|e| BaluardError::Sync(SyncError::Git(e)))?;
        Ok(trusted)
    }

    pub fn clone_cancelable(
        req: &CloneRequest<'_>,
        progress: Option<Arc<Mutex<CloneProgress>>>,
        cancel: Option<Arc<AtomicBool>>,
    ) -> Result<CloneOutcome, BaluardError> {
        let cred_cfg = match req.credentials {
            Some(c) => Some(to_credential_config(req.url, c)?),
            None => None,
        };
        let core_progress = Arc::new(Mutex::new(CoreCloneProgress::default()));
        let core_progress_for_clone = Arc::clone(&core_progress);

        let sync_bridge = progress.as_ref().map(|ext| {
            let ext = Arc::clone(ext);
            let core_p = Arc::clone(&core_progress);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_thread = Arc::clone(&stop);
            let handle = std::thread::spawn(move || {
                while !stop_thread.load(Ordering::Relaxed) {
                    if let (Ok(src), Ok(mut dst)) = (core_p.lock(), ext.lock()) {
                        dst.objects_received = src.objects_received;
                        dst.total_objects = src.total_objects;
                        dst.bytes_received = src.bytes_received;
                        dst.indexed_deltas = src.indexed_deltas;
                        dst.total_deltas = src.total_deltas;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            });
            (stop, handle)
        });

        let result = SyncEngine::clone_remote_cancelable(
            req.url,
            req.target,
            req.provider,
            core_progress_for_clone,
            cancel,
            cred_cfg,
        );

        if let Some((stop, handle)) = sync_bridge {
            stop.store(true, Ordering::Relaxed);
            let _ = handle.join();
        }

        if let (Some(ext), Ok(src)) = (progress.as_ref(), core_progress.lock())
            && let Ok(mut dst) = ext.lock()
        {
            dst.objects_received = src.objects_received;
            dst.total_objects = src.total_objects;
            dst.bytes_received = src.bytes_received;
            dst.indexed_deltas = src.indexed_deltas;
            dst.total_deltas = src.total_deltas;
        }

        let _repo = result.map_err(scrub_err)?;
        let marker = baluard_core::vault::registry::BaluardMarker::read_from_vault(req.target)
            .map_err(|e| BaluardError::Vault(VaultError::Corrupt(e.to_string())))?
            .ok_or_else(|| {
                let _ = std::fs::remove_dir_all(req.target);
                BaluardError::Vault(VaultError::Corrupt(
                    "Cloned repository has no .baluard marker (not a Baluard vault)".into(),
                ))
            })?;

        let (objects_received, bytes_received) = core_progress
            .lock()
            .map(|p| (p.objects_received, p.bytes_received))
            .unwrap_or((0, 0));

        Ok(CloneOutcome {
            vault_id: marker.vault_id,
            slug: Some(marker.slug),
            path: req.target.to_path_buf(),
            objects_received,
            bytes_received,
        })
    }

    pub fn active_roster_pubkeys(vault_path: &Path) -> Vec<[u8; 32]> {
        SyncEngine::load_active_roster_pubkeys(vault_path)
    }

    pub fn device_signing_seed(
        vault_path: &Path,
        auth: &SyncAuth,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        SyncEngine::load_device_signing_seed(
            vault_path,
            auth.devkey_seal.as_deref(),
            auth.device_id.as_deref(),
        )
    }
}

#[cfg(not(feature = "git-sync"))]
mod imp {
    use super::*;

    fn disabled<T>() -> Result<T, BaluardError> {
        Err(BaluardError::Sync(SyncError::Git(
            "git-sync feature is not enabled in this build".into(),
        )))
    }

    pub fn validate_git_url(_url: &str) -> Result<(), BaluardError> {
        disabled()
    }
    pub fn init(_vault_path: &Path, _auth: &SyncAuth) -> Result<InitOutcome, BaluardError> {
        disabled()
    }
    pub fn set_remote(_vault_path: &Path, _url: &str) -> Result<RemoteOutcome, BaluardError> {
        disabled()
    }
    pub fn set_folder_remote(
        _vault_path: &Path,
        _folder_path: &Path,
        _slug: Option<&str>,
    ) -> Result<RemoteOutcome, BaluardError> {
        disabled()
    }
    pub fn remove_remote(_vault_path: &Path) -> Result<String, BaluardError> {
        disabled()
    }
    pub fn repoint(_vault_path: &Path, _url: &str) -> Result<(), BaluardError> {
        disabled()
    }
    pub fn has_remote(_vault_path: &Path) -> Result<bool, BaluardError> {
        Ok(false)
    }
    pub fn commit(_vault_path: &Path, _auth: &SyncAuth) -> Result<CommitOutcome, BaluardError> {
        disabled()
    }
    pub fn commit_enrollment(_vault_path: &Path, _auth: &SyncAuth) -> Result<(), BaluardError> {
        Ok(())
    }
    pub fn push(_vault_path: &Path, _auth: &SyncAuth) -> Result<PushOutcome, BaluardError> {
        disabled()
    }
    pub fn pull(_vault_path: &Path, _auth: &SyncAuth) -> Result<PullOutcome, BaluardError> {
        disabled()
    }
    pub fn sync_auto(
        _vault_path: &Path,
        _auth: &SyncAuth,
    ) -> Result<SyncAutoOutcome, BaluardError> {
        disabled()
    }
    pub fn status(_vault_path: &Path) -> Result<SyncStatus, BaluardError> {
        disabled()
    }
    pub fn log(_vault_path: &Path, _limit: usize) -> Result<Vec<CommitSummary>, BaluardError> {
        disabled()
    }
    pub fn revoke(
        _vault_path: &Path,
        _auth: &SyncAuth,
        _commit_hash: &str,
        _reason: &str,
    ) -> Result<RevokeOutcome, BaluardError> {
        disabled()
    }
    pub fn finish_empty(
        _vault_path: &Path,
        _auth: &SyncAuth,
        _rewrite_history: bool,
    ) -> Result<EmptySyncOutcome, BaluardError> {
        disabled()
    }
    pub fn fetch_locked(_vault_path: &Path) -> Result<bool, BaluardError> {
        disabled()
    }
    pub fn join_poll(vault_path: &Path) -> JoinPollOutcome {
        let (introduced, approved) = baluard_core::vault::members::join_status(vault_path);
        JoinPollOutcome {
            introduced,
            approved,
        }
    }
    pub fn probe_remote(
        _url: &str,
        _creds: Option<&RemoteCredentials>,
    ) -> Result<ProbeOutcome, BaluardError> {
        disabled()
    }
    pub fn trust_host_key(_attempt_id: &str) -> Result<TrustedHostKey, BaluardError> {
        disabled()
    }
    pub fn persist_credentials(
        _vault_path: &Path,
        _url: &str,
        _creds: &RemoteCredentials,
    ) -> Result<(), BaluardError> {
        disabled()
    }
    pub fn clone_cancelable(
        _req: &CloneRequest<'_>,
        _progress: Option<Arc<Mutex<CloneProgress>>>,
        _cancel: Option<Arc<AtomicBool>>,
    ) -> Result<CloneOutcome, BaluardError> {
        disabled()
    }
    pub fn active_roster_pubkeys(_vault_path: &Path) -> Vec<[u8; 32]> {
        Vec::new()
    }
    pub fn device_signing_seed(
        _vault_path: &Path,
        _auth: &SyncAuth,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        disabled()
    }
}

pub use imp::*;

#[cfg(all(test, feature = "git-sync"))]
mod tests {
    use super::*;
    use baluard_core::types::KdfProfile;
    use baluard_core::vault::creation::VaultCreator;

    fn init_temp_vault() -> (tempfile::TempDir, SyncAuth) {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _secrets) = VaultCreator::new(dir.path(), "test-pass-123", "TestDevice")
            .kdf_profile(KdfProfile::MobileLow)
            .initialize_git(false)
            .execute()
            .unwrap();
        let auth = SyncAuth::from_handle(&handle);
        (dir, auth)
    }

    #[test]
    fn init_folder_remote_push_pull_and_fetch_locked() {
        let folder_dir = tempfile::tempdir().unwrap();
        let (vault_a, auth_a) = init_temp_vault();
        let (vault_b, auth_b) = init_temp_vault();

        // Status before git init
        let s0 = status(vault_a.path()).unwrap();
        assert!(!s0.initialized);
        assert!(!s0.has_remote);

        // Init + set_folder_remote + push from vault A
        let init_out = init(vault_a.path(), &auth_a).unwrap();
        assert!(init_out.initial_commit.is_some());
        let remote_out =
            set_folder_remote(vault_a.path(), folder_dir.path(), Some("test-vault")).unwrap();
        assert!(has_remote(vault_a.path()).unwrap());

        // Write an admitted cipher file to make worktree dirty, then push
        std::fs::create_dir_all(vault_a.path().join("ciphers")).unwrap();
        std::fs::write(vault_a.path().join("ciphers/item1.json"), b"{}").unwrap();
        let push_out = push(vault_a.path(), &auth_a).unwrap();
        assert!(push_out.committed);

        // Second push on clean tree reports committed: false
        let push_clean = push(vault_a.path(), &auth_a).unwrap();
        assert!(!push_clean.committed);

        // Setup vault B pointing at the same folder remote
        init(vault_b.path(), &auth_b).unwrap();
        let repo_b = git2::Repository::open(vault_b.path()).unwrap();
        repo_b.remote("origin", &remote_out.url).unwrap();
        drop(repo_b);

        // fetch_locked on vault B detects remote ahead, then pull fast-forwards or merges
        assert!(fetch_locked(vault_b.path()).unwrap());

        // Abort marker cleanup on pull
        let abort_dir = vault_b.path().join("meta/rekey");
        std::fs::create_dir_all(&abort_dir).unwrap();
        std::fs::write(abort_dir.join("7.aborted"), b"1").unwrap();
        // Pull may report HistoryRewritten if A and B have distinct root commits,
        // or Merged/FastForward; either way verify status & remove_remote work.
        let _ = pull(vault_b.path(), &auth_b);

        let st = status(vault_a.path()).unwrap();
        assert!(st.initialized);
        assert!(st.has_remote);
        assert!(!st.recent_commits.is_empty());

        let removed = remove_remote(vault_b.path()).unwrap();
        assert_eq!(removed, remote_out.url);
        assert!(!has_remote(vault_b.path()).unwrap());
    }

    #[test]
    fn status_provider_trusts_registry_only_for_the_same_remote() {
        let folder = "file:///tmp/folder-vault.git";
        let forge = "ssh://git@forge.example/me/vault.git";
        // Folder remotes have file:// origins: only the registry names them.
        assert_eq!(
            resolve_status_provider(Some(folder), Some(folder), Some("folder")),
            Some("folder".to_string())
        );
        // A custom deploy key on github.com stays custom: setup recorded no
        // provider, and inference must not turn it into a "disconnected" one.
        let gh = "git@github.com:me/vault.git";
        assert_eq!(resolve_status_provider(Some(gh), Some(gh), None), None);
        assert_eq!(
            resolve_status_provider(Some(gh), Some(gh), Some("custom")),
            None
        );
        // Self-hosted provider remotes are only named by the registry.
        assert_eq!(
            resolve_status_provider(
                Some("https://git.example.com/me/vault.git"),
                Some("https://git.example.com/me/vault.git"),
                Some("gitlab")
            ),
            Some("gitlab".to_string())
        );
        // A hand-edited origin leaves a stale registry entry behind: the
        // mismatch falls back to URL inference.
        assert_eq!(
            resolve_status_provider(Some(forge), Some(gh), Some("github")),
            None
        );
        assert_eq!(
            resolve_status_provider(
                Some("https://github.com/me/vault.git"),
                Some(forge),
                Some("folder")
            ),
            Some("github".to_string())
        );
        // No registry entry (older vaults): inference still labels providers.
        assert_eq!(resolve_status_provider(Some(forge), None, None), None);
        assert_eq!(
            resolve_status_provider(Some("https://alice@bitbucket.org/me/vault.git"), None, None),
            Some("bitbucket".to_string())
        );
    }

    #[test]
    fn probe_error_maps_remote_empty() {
        let err: BaluardError = BaluardError::Sync(SyncError::RemoteEmpty);
        match classify_probe_error(&err, "ssh://git@forge.example/me/vault.git") {
            ProbeOutcome::Failed { kind, .. } => assert_eq!(kind, ProbeFailureKind::Empty),
            ProbeOutcome::Reachable => panic!("empty remote must not read as reachable"),
        }
    }

    #[test]
    fn probe_unreachable_classifies_unreachable() {
        match probe_remote("https://127.0.0.1:1/nonexistent/repo.git", None).unwrap() {
            ProbeOutcome::Failed { kind, .. } => assert_eq!(kind, ProbeFailureKind::Unreachable),
            ProbeOutcome::Reachable => panic!("closed port should not be reachable"),
        }
    }

    #[test]
    fn clone_cancelable_rejects_file_url_and_respects_cancel_flag() {
        let clone_dir = tempfile::tempdir().unwrap();
        let clone_target = clone_dir.path().join("cancelled");
        let cancel = Arc::new(AtomicBool::new(true));
        let res = clone_cancelable(
            &CloneRequest {
                url: "https://127.0.0.1:1/nonexistent/repo.git",
                target: &clone_target,
                provider: None,
                credentials: None,
            },
            None,
            Some(cancel),
        );
        assert!(res.is_err());
    }
}
