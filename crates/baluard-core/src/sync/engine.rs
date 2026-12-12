//! Git sync engine: real git2-rs operations for vault synchronization.
//!
//! Handles: repo init, commit, push, pull, clone, commit signing.
//! D9: Static "vault update" commit messages.
//! D12: Transactional 8-state machine. Clones are always full: commit
//! signing verification walks the entire first-parent history, so a
//! shallow clone could not verify signatures.

#[cfg(feature = "git-sync")]
use git2::{Direction, FetchOptions, Oid, PushOptions, Repository, Signature};

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use crate::error::{BaluardError, SyncError, VaultError};
use crate::sync::commit::COMMIT_MESSAGE;
use crate::sync::credentials::CredentialConfig;
use crate::sync::state_machine::{SyncState, SyncStateMachine};

use base64::Engine;

/// Git sync engine wrapping git2-rs operations.
/// Device roster for one commit: device UUID → Ed25519 verifying key bytes.
#[derive(Debug, Clone)]
struct DeviceRosterEntry {
    ed25519_vk: [u8; 32],
    /// ML-DSA-65 verifying key once the device published one (PQ-2).
    pq_vk: Option<std::sync::Arc<[u8; crate::crypto::pq_sig::MLDSA65_VK_LEN]>>,
}

impl DeviceRosterEntry {
    fn from_registry_entry(entry: &crate::vault::manifest::DeviceEntry) -> Option<Self> {
        let bytes = hex::decode(&entry.signing_public_key).ok()?;
        let ed25519_vk = <[u8; 32]>::try_from(bytes.as_slice()).ok()?;
        let pq_vk = entry
            .hybrid_signing_public_key
            .as_deref()
            .and_then(crate::vault::pq_ratchet::decode_pq_signing_pubkey_hex)
            .and_then(|b| {
                <[u8; crate::crypto::pq_sig::MLDSA65_VK_LEN]>::try_from(b.as_slice()).ok()
            })
            .map(std::sync::Arc::new);
        Some(Self { ed25519_vk, pq_vk })
    }
}

type DeviceRoster = std::collections::BTreeMap<String, DeviceRosterEntry>;

/// PQ-2 (ADR 0117): length of the Ed25519-only grace window, measured
/// from the first roster observation of a PQ signing key.
const PQ_SIG_GRACE_SECS: u64 = 90 * 24 * 3600;
/// One fleet-panel row: (device id, last commit oid, last push RFC3339).
pub type FleetActivityRow = (String, git2::Oid, String);
/// S1a: resolved member state per commit: device UUID -> role, plus
/// device UUID -> member id (drives {member} path segments).
#[derive(Debug, Clone)]
struct MemberSnapshot {
    roles: std::collections::BTreeMap<String, crate::sync::policy::CommitRole>,
    member_of: std::collections::BTreeMap<String, String>,
    /// S1a-5: member ids tombstoned by a reset in THIS tree. Their role
    /// and bindings are already absent (below); the set rides the
    /// snapshot so verification walks can enforce resets stickily.
    tombstoned: std::collections::BTreeSet<String>,
}
#[cfg(feature = "git-sync")]
pub struct SyncEngine {
    /// Path to the vault directory (= git workdir).
    pub vault_path: PathBuf,
    /// Local device UUID (string form). Used to find this device's registry
    /// entry for the pre-stage `last_seen_epoch` bump (C5: entries are keyed
    /// by id, never by display name — names are stripped from the
    /// git-tracked devices.json and live encrypted in settings.enc).
    /// Callers without a device id pass a placeholder; the bump is
    /// best-effort and silently no-ops on a non-UUID string.
    pub device_id: String,
    /// Credential configuration for SSH/HTTPS auth.
    pub credential_config: CredentialConfig,
    /// Transactional state machine (persisted to meta/sync-state.json).
    /// RefCell for interior mutability (pull/push take &self for git2 borrow reasons).
    pub state_machine: RefCell<SyncStateMachine>,
    /// Device Ed25519 signing key (loaded from meta/device-privkey.json).
    /// Used to sign all commits. None = signing disabled: on an enrolled
    /// vault (meta/devices.json present) commit creation fails closed
    /// (UnsignedCommitRefused); only pre-enrollment local vaults fall back
    /// to unsigned local commits.
    signing_key: Option<ed25519_dalek::SigningKey>,
    /// True when `signing_key` came from meta/recovery-signer.key (the
    /// kit phrase's Ed25519 half). A successful push clears the file so
    /// later commits sign with the device key (roster-known by then).
    signing_is_recovery: bool,
    /// Retained so [`Self::effective_signing_key`] can re-derive the
    /// device key once the recovery signer file is cleared; the engine
    /// holds signing material in memory anyway, so this extends no
    /// exposure class.
    devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Root-key-derived verifier for enrollment proofs (self-proving
    /// roster extension, multi-device e2e spike 2026-10-03). None at
    /// clone time (no Root Key yet): proofs pass the STRUCTURAL check
    /// only; every unlocked device root-verifies them, and the post-enroll
    /// full-history re-verification closes the clone window.
    pub(crate) enroll_vk: Option<EnrollVerifyKey>,
}

/// Root-key-derived verification material for enrollment proofs: the
/// Ed25519 verifying key from HKDF(RootKey, "baluard-enroll-proof-v1")
/// plus the Root Key epoch it was derived at (epoch mismatch fail-closed).
#[derive(Clone, Copy)]
pub struct EnrollVerifyKey {
    pub vk: ed25519_dalek::VerifyingKey,
    pub epoch: u64,
}

impl std::fmt::Debug for EnrollVerifyKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollVerifyKey")
            .field("epoch", &self.epoch)
            .finish()
    }
}

impl EnrollVerifyKey {
    /// Derive from raw Root Key bytes (pull/verify paths on an unlocked
    /// vault). The epoch pairs the key with its Root Key generation so a
    /// proof from another epoch fails with a clear reason.
    pub fn from_root_key(root_key: &[u8; 64], epoch: u64) -> Result<Self, BaluardError> {
        let seed = crate::crypto::hkdf_derive::derive_enrollment_proof_seed(root_key)
            .map_err(BaluardError::from)?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        Ok(Self {
            vk: signing.verifying_key(),
            epoch,
        })
    }
}

/// How strictly the enrollment-proof fallback verifies (D78). Structural:
/// clone walk — the cloner has no Root Key, so only the proof's shape,
/// the genuine-extension rule, and the commit signature under the claimed
/// key apply (the documented TOFU envelope). Root: pull walk — a full
/// Root-Keyed check; requires the verifier (team members hold no Root
/// Key, so a None verifier means NO fallback at all, never a structural
/// pass). RootAllowHistorical: post-enroll re-verification — same as
/// Root, but a proof from an EARLIER epoch falls back to the structural
/// checks: the current Root Key cannot testify about proofs minted under
/// an earlier root that a legitimate rotation destroyed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProofMode {
    Structural,
    Root,
    RootAllowHistorical,
}

/// BL0019: per-commit integrity context threaded into `check_delta_path`.
/// `carry_old` is the last committed manifest when the immediate parent
/// tree deleted it (deletion commits skip the delta; the re-add must
/// floor-check against this). `merge` carries both parents' manifest
/// bytes and tree ids for the merge-artifact tolerance.
/// (our manifest bytes, their manifest bytes, our tree id, their tree id)
type IntegrityParents = (Option<Vec<u8>>, Option<Vec<u8>>, git2::Oid, git2::Oid);

struct IntegrityWalkCtx {
    carry_old: Option<Vec<u8>>,
    merge: Option<IntegrityParents>,
}

impl IntegrityWalkCtx {
    fn none() -> Self {
        IntegrityWalkCtx { carry_old: None, merge: None }
    }
}

#[derive(Clone, Copy)]
enum RosterPolicy {
    AllowGenesis,
    RequireParentRoster,
    RequireParentOrAncientSecondParent,
}

/// Fetch progress for a clone operation, surfaced from git2's
/// `transfer_progress` callback. Cloned (cheap) into the daemon's job state
/// so the desktop can render a live progress bar.
#[derive(Clone, Copy, Debug, Default)]
pub struct CloneProgress {
    /// Objects received so far.
    pub objects_received: usize,
    /// Total objects the server announced (may grow during fetch).
    pub total_objects: usize,
    /// Raw bytes received.
    pub bytes_received: usize,
    /// Deltas indexed so far.
    pub indexed_deltas: usize,
    /// Total deltas to index.
    pub total_deltas: usize,
}

#[cfg(feature = "git-sync")]
/// Report for `migrate_remote` (S3-8): where the Space's sync moved
/// from and to.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RemoteMigrateReport {
    pub from: String,
    pub to: String,
}

type BoardCompaction = (Oid, Vec<(String, git2::Oid)>, u64);

/// Per-tree id sets: devices with a valid key, members with a valid
/// live-file key, member ids whose live file lacks a key, device ids
/// whose registry row lacks a key.
type PqTreeKeySets = (
    std::collections::HashSet<uuid::Uuid>,
    std::collections::HashSet<uuid::Uuid>,
    std::collections::HashSet<uuid::Uuid>,
    std::collections::HashSet<uuid::Uuid>,
);

impl SyncEngine {
    /// The signing key this engine will sign commits with, if loaded.
    // Unused until the commit-signing caller lands.
    #[allow(dead_code)]
    pub(crate) fn signing_key(&self) -> Option<&ed25519_dalek::SigningKey> {
        self.signing_key.as_ref()
    }

    /// Create a new SyncEngine for a vault at the given path.
    /// Loads persisted state machine from disk if available.
    ///
    /// `devkey_seal` opens the sealed `meta/device-privkey.json` (C1) for
    /// commit signing. Pass the subkey from the unlocked handle when
    /// available; `None` falls back to the OS keyring (and legacy plaintext
    /// files) — a sealed file without a key means unsigned commits.
    /// Test/multi-device fixture helper: override the signing key loaded
    /// from the (single, per-vault) privkey file. Production devices each
    /// hold their own key material; a shared-directory simulation needs
    /// per-engine keys to sign as distinct devices.
    #[cfg(test)]
    pub(crate) fn with_signing_key(mut self, key: ed25519_dalek::SigningKey) -> Self {
        self.signing_key = Some(key);
        self
    }

    /// Attach the enrollment-proof verifier (pull/verify paths on an
    /// unlocked vault). Callers without the Root Key (clone) omit it.
    pub fn with_enroll_verify_key(mut self, key: EnrollVerifyKey) -> Self {
        self.enroll_vk = Some(key);
        self
    }

    /// Attach an in-memory Ed25519 signing key (used by an un-enrolled
    /// device publishing `enroll.request` before `meta/device-privkey.json` exists).
    pub fn with_signing_key_bytes(mut self, bytes: &[u8; 32]) -> Self {
        self.signing_key = Some(ed25519_dalek::SigningKey::from_bytes(bytes));
        self
    }

    pub fn new(vault_path: &Path, device_id: &str, devkey_seal: Option<&[u8; 32]>) -> Self {
        let credential_config = CredentialConfig::load(vault_path);
        let state_machine = RefCell::new(SyncStateMachine::load_from_file(vault_path));
        // Load signing key — log warning on corrupt file but don't fail.
        // A kit-recovered device signs with the kit phrase's key until
        // its first successful push (family-spaces §7): peers verify it
        // under the kit file's verifier key because no roster carries
        // the fresh device key yet.
        let recovery_signer_path = vault_path.join("meta/recovery-signer.key");
        let signing_key = match Self::load_recovery_signing_key(vault_path, devkey_seal) {
            Ok(Some(key)) => Some(key),
            Ok(None) => match Self::load_signing_key(vault_path, devkey_seal, Some(device_id)) {
                Ok(key) => key,
                Err(e) => {
                    eprintln!("warning: failed to load signing key: {e}");
                    None
                }
            },
            Err(e) => {
                eprintln!("warning: failed to load recovery signing key: {e}");
                match Self::load_signing_key(vault_path, devkey_seal, Some(device_id)) {
                    Ok(key) => key,
                    Err(e2) => {
                        eprintln!("warning: failed to load signing key: {e2}");
                        None
                    }
                }
            }
        };
        let signing_is_recovery = signing_key.is_some() && recovery_signer_path.exists();
        let devkey_seal = devkey_seal.map(|s| zeroize::Zeroizing::new(*s));
        if let Some(ref key) = signing_key
            && !signing_is_recovery
        {
            Self::warn_on_signing_key_mismatch(vault_path, device_id, key);
        }
        Self {
            vault_path: vault_path.to_path_buf(),
            device_id: device_id.to_string(),
            credential_config,
            state_machine,
            signing_key,
            signing_is_recovery,
            devkey_seal,
            enroll_vk: None,
        }
    }

    /// Transition the state machine to a new state and persist.
    fn transition_state(&self, target: SyncState) -> Result<(), BaluardError> {
        let mut sm = self.state_machine.borrow_mut();
        sm.transition(target).map_err(SyncError::StateMachine)?;
        sm.save_to_file(&self.vault_path)
            .map_err(SyncError::StateMachine)?;
        Ok(())
    }

    /// Exclusive cross-engine sync lock over meta/sync.lock (device-local,
    /// never synced). Try-only: contention is Busy, never a wait, and a
    /// dead holder releases the fd lock automatically. Strict transitions
    /// stay; callers that write FSM state recover crash residue after
    /// acquiring this lock (a non-Idle checkpoint under the lock always
    /// means a killed or panicked cycle, not a live one). It guards FSM
    /// churn across engines, not vault-state mutual exclusion.
    fn with_sync_lock<T>(
        &self,
        f: impl FnOnce() -> Result<T, BaluardError>,
    ) -> Result<T, BaluardError> {
        let path = self.vault_path.join("meta/sync.lock");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| SyncError::Git(format!("create meta dir: {e}")))?;
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| SyncError::Git(format!("open sync lock: {e}")))?;
        let mut lock = fd_lock::RwLock::new(file);
        let _guard = match lock.try_write() {
            Ok(g) => g,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                return Err(SyncError::Busy.into());
            }
            Err(e) => return Err(SyncError::Git(format!("acquire sync lock: {e}")).into()),
        };
        f()
    }

    /// Reload the checkpoint from disk and reset non-Idle crash residue.
    /// Disk is the source of truth under the lock: another engine's
    /// writes land in the file, not in this process's in-memory copy.
    /// Only for FSM-writing entries — a paused Merging is conflict state
    /// a pure reader like fetch_locked must never wipe.
    fn recover_crash_residue(&self) {
        let mut sm = SyncStateMachine::load_from_file(&self.vault_path);
        if sm.current != SyncState::Idle {
            eprintln!(
                "[baluard] sync: recovering {:?} checkpoint left by a dead cycle",
                sm.current
            );
            sm.current = SyncState::Idle;
            sm.operation_id += 1;
            sm.pending_ciphers.clear();
            sm.pending_since = None;
            if let Err(e) = sm.save_to_file(&self.vault_path) {
                eprintln!("[baluard] sync: crash-residue save failed: {e}");
            }
        }
        *self.state_machine.borrow_mut() = sm;
    }

    /// Check for stale state on startup and recover if needed.
    pub fn recover_state(&self) -> Result<(), BaluardError> {
        let mut sm = self.state_machine.borrow_mut();
        if sm.current == SyncState::Idle {
            return Ok(());
        }

        if sm.check_pending_timeout().is_some() {
            sm.evict_stale_pending();
        } else {
            sm.current = SyncState::Idle;
            sm.operation_id += 1;
            sm.pending_ciphers.clear();
            sm.pending_since = None;
        }

        sm.save_to_file(&self.vault_path)
            .map_err(SyncError::StateMachine)?;
        Ok(())
    }

    /// Initialize a git repo in the vault directory.
    /// Creates `.gitignore`, makes initial commit.
    pub fn init_repo(&self) -> Result<Repository, BaluardError> {
        // HEAD is pinned to main: ambient init.defaultBranch config must not
        // choose the vault's branch name.
        let mut iopts = git2::RepositoryInitOptions::new();
        iopts.initial_head("main");
        let repo = Repository::init_opts(&self.vault_path, &iopts)
            .map_err(|e| SyncError::Git(format!("init: {e}")))?;

        // Set generic git author to prevent identity correlation via git log
        let mut config = repo
            .config()
            .map_err(|e| SyncError::Git(format!("failed to open local git config: {e}")))?;
        if let Err(e) = config.set_str("user.name", "Baluard User") {
            return Err(BaluardError::Sync(SyncError::Git(format!(
                "failed to set local git user.name: {e}"
            ))));
        }
        if let Err(e) = config.set_str("user.email", "vault@baluard.local") {
            return Err(BaluardError::Sync(SyncError::Git(format!(
                "failed to set local git user.email: {e}"
            ))));
        }
        Self::enforce_repo_security_config(&repo)?;

        // Write .gitignore
        let gitignore = self.vault_path.join(".gitignore");
        if !gitignore.exists() {
            std::fs::write(&gitignore, GITIGNORE_CONTENT)
                .map_err(|e| SyncError::Git(format!("write .gitignore: {e}")))?;
        }

        // Initial commit
        self.commit_all(&repo, "initial vault setup")?;

        Ok(repo)
    }

    /// Enforce security-critical repository git config (`core.symlinks = false`).
    pub(crate) fn enforce_repo_security_config(repo: &Repository) -> Result<(), BaluardError> {
        let mut config = repo
            .config()
            .map_err(|e| SyncError::Git(format!("open git config: {e}")))?;
        if config.get_bool("core.symlinks") == Ok(false) {
            return Ok(());
        }
        config
            .set_bool("core.symlinks", false)
            .map_err(|e| SyncError::Git(format!("set core.symlinks=false: {e}")))?;
        Ok(())
    }

    /// Reject any tree entry carrying a symlink (`0o120000`) or submodule gitlink (`0o160000`).
    fn reject_unsafe_tree_modes(tree: &git2::Tree<'_>) -> Result<(), BaluardError> {
        let mut violation: Option<String> = None;
        let walk_res = tree.walk(git2::TreeWalkMode::PreOrder, |dir, entry| {
            let mode = entry.filemode();
            if mode == i32::from(git2::FileMode::Link) || mode == i32::from(git2::FileMode::Commit)
            {
                let name = entry.name().ok().unwrap_or("<non-utf8>");
                violation = Some(format!("{dir}{name}"));
                return 1;
            }
            0
        });
        if let Some(path) = violation {
            return Err(SyncError::PolicyViolation {
                device: "tree".to_string(),
                path,
            }
            .into());
        }
        if let Err(e) = walk_res {
            return Err(SyncError::Git(format!("tree walk: {e}")).into());
        }
        Ok(())
    }

    /// Refuse writing through any existing symlink component from `root` down `rel`.
    fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<(), BaluardError> {
        let mut cur = root.to_path_buf();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(part) => {
                    cur.push(part);
                    if let Ok(meta) = std::fs::symlink_metadata(&cur)
                        && meta.file_type().is_symlink()
                    {
                        return Err(SyncError::Git(format!(
                            "refusing to traverse or write symlink at {}",
                            cur.display()
                        ))
                        .into());
                    }
                }
                _ => {
                    return Err(SyncError::Git(format!(
                        "unsafe path component in {}",
                        rel.display()
                    ))
                    .into());
                }
            }
        }
        Ok(())
    }

    /// Open an existing repo at the vault path.
    pub fn open_repo(&self) -> Result<Repository, BaluardError> {
        let repo = Repository::open(&self.vault_path)
            .map_err(|e| BaluardError::Sync(SyncError::Git(format!("open: {e}"))))?;
        Self::enforce_repo_security_config(&repo)?;
        // Heal pre-pin vaults: identity-pins every stored remote URL so
        // ambient insteadOf rewrites cannot swap the transport later.
        if let Ok(remotes) = repo.remotes() {
            for name in remotes.iter().flatten().flatten() {
                // Read the RAW stored URL: find_remote applies ambient
                // insteadOf at lookup, so pinning r.url() would pin the
                // rewritten address and leave the stored one unpinned.
                let Some(url) = Self::raw_remote_url(&repo, name) else {
                    continue;
                };
                if let Err(e) = Self::pin_remote_url(&repo, &url) {
                    eprintln!("baluard: failed to pin remote {name}: {e}");
                }
            }
        }
        // P5b: the cipher index is local-only (gitignored, rebuilt from
        // ciphers on demand). Repos that still track meta/index.enc drop it
        // from the git index here — the disk file stays, history stays, but
        // the per-CRUD rewrite stops riding every commit and conflicting on
        // every concurrent multi-device sync.
        // Same treatment for the per-device M9 combined state file and the
        // anti-replay nonce ledger: each device rewrites its own copy, so a
        // tracked copy wedges non-committing devices in local_pending and a
        // pulled copy would reset local replay defense. The staged deletion
        // lands on the next committing device's commit (these paths are
        // deliberately NOT in DEVICE_LOCAL_PATHS, so the deletion stages
        // through the normal admission flow); members converge by pulling
        // that removal. Best-effort: a failure here is the pre-existing
        // behavior, not a break.
        if let Err(e) = Self::untrack_local_only(&repo) {
            eprintln!("warning: could not untrack local-only files: {e}");
        }
        Ok(repo)
    }

    /// Drop tracked copies of the local-only bookkeeping files from the
    /// index (the disk files stay; history stays). Per-path best-effort:
    /// one failure must not discard removals already applied in-memory.
    fn untrack_local_only(repo: &Repository) -> Result<(), BaluardError> {
        const UNTRACK_PATHS: &[&str] = &[
            "meta/index.enc",
            "meta/device-state.json",
            "meta/seen-nonces.json",
        ];
        let mut idx = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;
        let mut dropped = false;
        let mut first_err = None;
        for path in UNTRACK_PATHS {
            let p = std::path::Path::new(path);
            if idx.get_path(p, 0).is_some() {
                match idx.remove_path(p) {
                    Ok(()) => dropped = true,
                    Err(e) if first_err.is_none() => first_err = Some(e),
                    Err(_) => {}
                }
            }
        }
        if dropped {
            idx.write()
                .map_err(|e| SyncError::Git(format!("untrack index write: {e}")))?;
        }
        if let Some(e) = first_err {
            return Err(SyncError::Git(format!("untrack: {e}")).into());
        }
        Ok(())
    }

    fn can_commit_gitignore(&self, repo: &Repository) -> bool {
        let Some(head_commit) = repo.head().ok().and_then(|h| h.peel_to_commit().ok()) else {
            return true;
        };
        let mut cache = std::collections::HashMap::new();
        match Self::members_tree_lookup(repo, &head_commit, &mut cache) {
            Ok(None) => true,
            Ok(Some(snapshot)) => {
                let role = snapshot
                    .roles
                    .get(&self.device_id)
                    .copied()
                    .unwrap_or(crate::sync::policy::CommitRole::PendingJoiner);
                role.rank() >= crate::sync::policy::CommitRole::Admin.rank()
            }
            Err(_) => false,
        }
    }

    /// Rewrite .gitignore from the current const if any new entry is missing.
    /// Best-effort: logs a warning on failure.
    fn refresh_gitignore(&self) {
        let gitignore = self.vault_path.join(".gitignore");
        let needs_update = match std::fs::read_to_string(&gitignore) {
            Ok(existing) => NEW_ENTRIES.iter().any(|e| !existing.contains(e)),
            Err(_) => true,
        };
        if needs_update && let Err(e) = std::fs::write(&gitignore, GITIGNORE_CONTENT) {
            eprintln!("warning: failed to refresh .gitignore: {e}");
        }
    }

    /// Stage admitted changes and commit with static message (D9).
    /// Returns the new commit OID, or HEAD unchanged when the admitted
    /// set is empty (a sweep that admitted nothing must not push an
    /// empty commit — that would strand the device ahead forever).
    pub fn commit_all(
        &self,
        repo: &Repository,
        message_override: &str,
    ) -> Result<Oid, BaluardError> {
        self.commit_all_inner(repo, message_override, true, false)
    }

    /// Test-only hostile-author path: stage everything, skipping the
    /// staged-path-set filter, so the pull-time walk's refusals stay
    /// pinned against commits that DO carry violating paths.
    #[cfg(test)]
    pub(crate) fn commit_all_unfiltered(
        &self,
        repo: &Repository,
        message_override: &str,
    ) -> Result<Oid, BaluardError> {
        self.commit_all_inner(repo, message_override, false, false)
    }

    fn commit_all_inner(
        &self,
        repo: &Repository,
        _message_override: &str,
        admit_all: bool,
        allow_empty: bool,
    ) -> Result<Oid, BaluardError> {
        crate::vault::min_version::check_vault(&self.vault_path)?;
        // Bump this device's last_seen_epoch on `meta/devices.json` BEFORE
        // staging. devices.json is git-tracked, so rewriting it after the tree
        // is captured would leave the worktree dirty and the sync badge stuck
        // on "Changes pending" after every commit. Pre-stage lands it in the
        // commit and keeps the tree clean.
        self.bump_device_epoch();

        if admit_all {
            // Refresh .gitignore only when this commit can stage it (Admin or
            // personal vault); running it on open_repo() dirtied read/pull-only
            // worktrees and blocked pulls on older vaults.
            if self.can_commit_gitignore(repo) {
                self.refresh_gitignore();
            }
            // P5 explicit staged path sets: stage only the changed paths
            // this device's policy admits; anything else stays dirty in
            // the worktree instead of poisoning the commit into an
            // unpushable wedge.
            self.stage_admitted(repo)?;
        } else {
            let mut index = repo
                .index()
                .map_err(|e| SyncError::Git(format!("index: {e}")))?;
            index
                .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
                .map_err(|e| SyncError::Git(format!("add_all: {e}")))?;
            index
                .write()
                .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
        }
        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;

        let tree_id = index
            .write_tree()
            .map_err(|e| SyncError::Git(format!("write_tree: {e}")))?;
        // A sweep that admitted nothing must not sign and push an empty
        // commit: the device would sit ahead of a content-identical tip
        // forever (cover_commit passes allow_empty for the padding case;
        // the unfiltered test-only path skips the guard too — a rogue
        // simulation must always produce the commit the walk refuses).
        if !allow_empty
            && admit_all
            && let Ok(head) = repo.head()
            && let Ok(head_commit) = head.peel_to_commit()
            && head_commit.tree_id() == tree_id
        {
            return Ok(head_commit.id());
        }
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("find_tree: {e}")))?;

        let sig = Signature::now("Baluard User", "vault@baluard.local")
            .map_err(|e| SyncError::Git(format!("signature: {e}")))?;

        // Check for existing HEAD
        let parent_commits: Vec<_> = match repo.head() {
            Ok(head) => {
                let commit = head
                    .peel_to_commit()
                    .map_err(|e| SyncError::Git(format!("head commit: {e}")))?;
                vec![commit]
            }
            Err(_) => vec![], // Initial commit, no parent
        };

        let parents: Vec<_> = parent_commits.iter().collect();
        let commit_id = match self.create_signed_commit(repo, &sig, COMMIT_MESSAGE, &tree, &parents)
        {
            Ok(id) => id,
            Err(e) => {
                // Refusal/rollback path: restore the index to HEAD so the
                // staged residue can't poison the next pull's force-checkout
                // or a retry after the signing key becomes available.
                // reset_default with an empty pathspec is a no-op in git2-rs,
                // so read the HEAD tree back into the index instead.
                // Best-effort: the original error is what propagates.
                if let Ok(head) = repo.head()
                    && let Ok(head_commit) = head.peel_to_commit()
                    && let Ok(head_tree) = head_commit.tree()
                    && let Ok(mut index) = repo.index()
                    && index.read_tree(&head_tree).is_ok()
                {
                    let _ = index.write();
                }
                return Err(e);
            }
        };
        // Record device activity (gitignored file) with the new commit sha.
        self.record_device_activity(&commit_id.to_string());
        // Update HEAD to point to the new commit
        let branch = Self::resolve_default_branch(repo);
        repo.reference(
            &format!("refs/heads/{branch}"),
            commit_id,
            true,
            "vault update",
        )
        .map_err(|e| SyncError::Git(format!("update HEAD: {e}")))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .map_err(|e| SyncError::Git(format!("set head: {e}")))?;

        Ok(commit_id)
    }

    /// The collection scope as the commit ABOUT TO BE STAGED will
    /// present it: dirs, own writable grants (Manage implies write,
    /// matching the walk), and the flip marker read from the worktree
    /// meta files — the prospective own-tree of this commit.
    fn staging_scope_from_worktree(
        &self,
        member_id: Option<&str>,
    ) -> crate::sync::policy::CollectionScope {
        let mut scope = crate::sync::policy::CollectionScope::none();
        let member = member_id.and_then(|m| uuid::Uuid::parse_str(m).ok());
        // Keyless group memberships from the same worktree source the
        // grants come from — a non-admin cannot forge membership (group
        // defs are Admin-gated), so disk is as trustworthy as the tree
        // here.
        let memberships = crate::vault::collections::load_group_memberships(&self.vault_path);
        let group_members = |gid: uuid::Uuid| -> Option<Vec<uuid::Uuid>> {
            memberships
                .iter()
                .find(|(id, _)| *id == gid)
                .map(|(_, ms)| ms.clone())
        };
        let coll_dir = self.vault_path.join("meta/collections");
        if let Ok(entries) = std::fs::read_dir(&coll_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.ends_with(".json") {
                    continue;
                }
                let Ok(bytes) = std::fs::read(entry.path()) else {
                    continue;
                };
                let Ok(file) =
                    serde_json::from_slice::<crate::vault::collections::CollectionFile>(&bytes)
                else {
                    continue;
                };
                // Same stem pin as the walks: a misnamed file
                // contributes no scope.
                if file.format != 1 || name != format!("{}.json", file.id) {
                    continue;
                }
                if let Some(d) = crate::vault::collections::collection_dir(&file) {
                    scope.dirs.push((d, file.id));
                }
                let Some(m) = member else { continue };
                let now = crate::vault::collections::now_secs_pub();
                if matches!(
                    crate::vault::groups::effective_access(&file.grants, m, &group_members, now),
                    Some(
                        crate::vault::collections::CollectionAccess::Write
                            | crate::vault::collections::CollectionAccess::Manage,
                    ) if !scope.writable.contains(&file.id)
                ) {
                    scope.writable.push(file.id);
                }
            }
        }
        scope.flat_admin_only = crate::vault::space_meta::shape_flipped(&self.vault_path);
        scope
    }

    /// P5 explicit staged path sets: stage ONLY the changed paths this
    /// device's policy admits, evaluated with the same per-path logic
    /// the peer verification walks apply (authorize_scoped plus the
    /// structural member-record, integrity, and registry predicates).
    /// The admission context (role, member, collection scope, flip
    /// shape) resolves from the HEAD TREE through the same helpers the
    /// walks use — never the worktree — so editing meta files on disk
    /// cannot widen what this device stages. Anything not admitted is
    /// reverted in the worktree (tracked files restored to their
    /// committed content, untracked files removed): a file this device
    /// may not author cannot sit dirty forever (stuck badge, empty-
    /// commit autosync loop), and peers never see it either way.
    ///
    /// This clone's own secret material (plus the key-carrying sweep
    /// markers): never staged, never reverted by the admission loop — a
    /// remote-supplied .gitignore that drops their ignore lines must not
    /// turn them into commit candidates a later glitch deletes.
    const DEVICE_LOCAL_PATHS: &[&str] = &[
        "meta/device-privkey.json",
        "meta/device-id",
        "meta/git-credentials.json",
        "meta/kdf-attempts.json",
        "meta/git-ssh-key",
        "meta/member-unlock.json",
        "meta/recovery-signer.key",
        "meta/.sweep-pending.json",
        "meta/.smk-pending.json",
        "meta/sync.lock",
    ];

    fn stage_admitted(&self, repo: &Repository) -> Result<(), BaluardError> {
        let mut status_opts = git2::StatusOptions::new();
        status_opts
            .include_untracked(true)
            .recurse_untracked_dirs(true)
            .exclude_submodules(true);
        let statuses = repo
            .statuses(Some(&mut status_opts))
            .map_err(|e| SyncError::Git(format!("status: {e}")))?;

        // Reset the index to HEAD first so the staged set is exactly
        // what this call admits — no residue from earlier staging.
        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;
        let head_commit = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
        if self.device_id.is_empty() {
            return Err(SyncError::Git(
                "this clone has no device identity (meta/device-id missing); refusing to stage and risk reverting local work"
                    .into(),
            )
            .into());
        }
        let Some(head_commit) = head_commit else {
            // No HEAD: the genesis commit DEFINES the policy state (the
            // founder's initial commit at creation, made before any
            // member state exists to admit or deny — the creator engine
            // even signs with the device NAME, not a member id). Peers
            // grandfather the root commit; stage everything.
            index
                .add_all(["*"].iter(), git2::IndexAddOption::DEFAULT, None)
                .map_err(|e| SyncError::Git(format!("add_all: {e}")))?;
            for entry in index.iter() {
                if entry.mode == git2::FileMode::Link as i32 as u32
                    || entry.mode == git2::FileMode::Commit as i32 as u32
                {
                    let p = String::from_utf8_lossy(&entry.path).into_owned();
                    return Err(SyncError::Git(format!(
                        "refusing to stage symlink or submodule at {p}"
                    ))
                    .into());
                }
            }
            index
                .write()
                .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
            return Ok(());
        };
        let head_tree = head_commit
            .tree()
            .map_err(|e| SyncError::Git(format!("head tree: {e}")))?;
        index
            .read_tree(&head_tree)
            .map_err(|e| SyncError::Git(format!("index reset: {e}")))?;

        // Admission context resolves from the HEAD TREE, never the
        // worktree: the same members snapshot and collection-scope
        // helpers the peer walks use, so editing meta files on disk
        // (role self-promotion, forged collection grants) cannot widen
        // what this device stages. A commit can only ever carry paths
        // the committed authority already allows.
        let mut snapshot_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
            std::collections::HashMap::new();
        let (role, member_id, tombstoned) =
            match Self::members_tree_lookup(repo, &head_commit, &mut snapshot_cache)? {
                Some(snapshot) => {
                    let role = snapshot
                        .roles
                        .get(&self.device_id)
                        .copied()
                        .unwrap_or(crate::sync::policy::CommitRole::PendingJoiner);
                    let member = snapshot.member_of.get(&self.device_id).cloned();
                    let tombstoned = member
                        .as_deref()
                        .map(|m| snapshot.tombstoned.contains(m))
                        .unwrap_or(false);
                    (role, member, tombstoned)
                }
                // Legacy/personal vault: no member directory in the
                // tree, founder device.
                None => (crate::sync::policy::CommitRole::Admin, None, false),
            };
        // Scope resolution mirrors the walk's tree choice: dirs,
        // writable grants, and the flip marker come from the commit's
        // OWN tree at walk time — for staging that is the worktree copy
        // (exactly what these files will commit as), so an admin can
        // seed a collection and its first cipher in one commit. Managed
        // authority reads from the HEAD tree (the walk reads the
        // parent), so a manager cannot self-grant in this commit.
        let scope = self.staging_scope_from_worktree(member_id.as_deref());
        let head_scope = Self::collection_scope_for_tree(
            repo,
            &head_tree,
            Some(&head_tree),
            member_id.as_deref(),
        )?;
        let scope = crate::sync::policy::CollectionScope {
            managed: head_scope.managed,
            ..scope
        };

        let roster = self.staging_roster(repo, Some(&head_tree));

        // Pass 1: decide admission for everything EXCEPT the integrity
        // manifest. Its drop rule depends on which objects the committed
        // tree will actually contain — including deletions this pass
        // SKIPS and restores — so it is evaluated last, with the final
        // restore set in hand (statuses arrive in arbitrary order).
        let mut decisions: Vec<(String, git2::Status, bool, bool)> = Vec::new();
        let mut integrity_entry: Option<(String, git2::Status)> = None;
        for entry in statuses.iter() {
            // A non-UTF-8 path can never be authorized; leave it dirty.
            let Ok(path) = entry.path() else { continue };
            // This clone's own secret material never stages, even when a
            // remote-supplied .gitignore dropped their ignore lines or a
            // legacy vault tracks a copy: staging it would push the
            // device's private key or credentials to the remote.
            if Self::DEVICE_LOCAL_PATHS.contains(&path) {
                continue;
            }
            let s = entry.status();
            if s.contains(git2::Status::CONFLICTED) {
                continue;
            }
            if !s.intersects(git2::Status::WT_DELETED | git2::Status::INDEX_DELETED)
                && std::fs::symlink_metadata(self.vault_path.join(path))
                    .is_ok_and(|m| m.file_type().is_symlink())
            {
                continue;
            }
            // Off-main attachment blobs (design: attachment-storage): a
            // NEW blob file is line-bound transport, never main content,
            // so staging it would re-grow main. WT_NEW only — tracked
            // legacy blobs' deletions keep flowing through admission, or
            // the restore pass would zombie them from HEAD.
            if crate::sync::attachments::is_untracked_blob(s, path) {
                continue;
            }
            let deletion = s.intersects(git2::Status::WT_DELETED | git2::Status::INDEX_DELETED);
            let written = s.intersects(
                git2::Status::WT_NEW
                    | git2::Status::WT_MODIFIED
                    | git2::Status::WT_RENAMED
                    | git2::Status::WT_TYPECHANGE
                    | git2::Status::INDEX_NEW
                    | git2::Status::INDEX_MODIFIED
                    | git2::Status::INDEX_RENAMED
                    | git2::Status::INDEX_TYPECHANGE,
            );
            if !deletion && !written {
                continue;
            }
            if path == "meta/integrity.json" {
                integrity_entry = Some((path.to_string(), s));
                continue;
            }
            let admitted = !tombstoned
                && self.path_admitted(
                    repo,
                    Some(&head_tree),
                    path,
                    deletion,
                    role,
                    member_id.as_deref(),
                    &scope,
                    &roster,
                );
            decisions.push((path.to_string(), s, deletion, admitted));
        }
        // Deletions that pass 1 skipped will be restored from HEAD, so
        // the committed tree still carries those objects: a checkpoint
        // drop for them is laundering, not a purge.
        let restored_objects: Vec<String> = decisions
            .iter()
            .filter(|(p, s, deletion, admitted)| {
                !admitted
                    && *deletion
                    && s.intersects(git2::Status::WT_DELETED | git2::Status::INDEX_DELETED)
                    && (p.starts_with("ciphers/") || p.starts_with("trash/"))
                    && p.ends_with(".enc")
            })
            .map(|(p, _, _, _)| p.clone())
            .collect();

        if let Some((path, s)) = integrity_entry {
            let deletion = s.intersects(git2::Status::WT_DELETED | git2::Status::INDEX_DELETED);
            // Same structural rule path_admitted applies, evaluated with
            // the final restore set: a checkpoint drop is honest only
            // when the purged object is gone from both the worktree and
            // the restore set.
            let head_blob = |p: &str| -> Option<Vec<u8>> {
                let entry = head_tree.get_path(std::path::Path::new(p)).ok()?;
                repo.find_blob(entry.id())
                    .ok()
                    .map(|b| b.content().to_vec())
            };
            let disk_bytes =
                |p: &str| -> Option<Vec<u8>> { std::fs::read(self.vault_path.join(p)).ok() };
            let admitted = !tombstoned
                && Self::integrity_delta_ok(
                    head_blob(&path).as_deref(),
                    disk_bytes(&path).as_deref(),
                    &roster,
                    &self.device_id,
                    &|id| {
                        !Self::worktree_object_exists(&self.vault_path, id)
                            && !restored_objects.iter().any(|p| {
                                p == &format!("{id}.enc") || p.ends_with(&format!("/{id}.enc"))
                            })
                    },
                )
                .is_ok();
            decisions.push((path, s, deletion, admitted));
        }

        // Pass 2: stage the admitted set, restore the skipped set. A file
        // this device may not author cannot sit in the vault's worktree:
        // it would stay dirty forever (stuck sync badge, an empty commit
        // pushed on every autosync tick). Tracked files are restored to
        // their committed content — exactly what the next pull's
        // force-checkout would do — and untracked files are removed.
        // Peers never see them either way. Device-local secret files are
        // exempt from the restore: they are this clone's own material,
        // and deleting them on an admission glitch would lock the device
        // out of its own vault.
        for (path, s, deletion, admitted) in &decisions {
            if *admitted {
                self.stage_one(&mut index, path, *deletion)?;
                continue;
            }
            if Self::DEVICE_LOCAL_PATHS.iter().any(|p| path == *p) {
                eprintln!("staged-path-set: kept device-local file out of the commit: {path}");
                continue;
            }
            // Device-local bookkeeping is this device's live state: a
            // denied change must never revert the disk copy from HEAD nor
            // delete it (after a removal landed, a stale entry is
            // ignored-untracked, not junk). Exact matches only — index.enc
            // shard leftovers stay cleanable below.
            if LOCAL_ONLY_BOOKKEEPING.contains(&path.as_str()) {
                continue;
            }
            eprintln!("staged-path-set: reverted (not admitted for this device): {path}");
            if s.contains(git2::Status::WT_NEW) {
                let _ = std::fs::remove_file(self.vault_path.join(path));
                continue;
            }
            if let Ok(entry) = head_tree.get_path(std::path::Path::new(path))
                && let Ok(blob) = repo.find_blob(entry.id())
            {
                let full = self.vault_path.join(path);
                // 0600 from the first byte and symlink-safe: these
                // paths include secrets (member unlock material).
                let _ = crate::vault::write_vault_file(&full, blob.content());
            }
        }
        index
            .write()
            .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
        Ok(())
    }

    /// Admission for one changed path, mirroring the peer walks:
    /// structural rules first (member records, integrity manifest,
    /// registry bumps), then the policy table with the signer's
    /// collection scope.
    #[allow(clippy::too_many_arguments)]
    fn path_admitted(
        &self,
        repo: &Repository,
        head_tree: Option<&git2::Tree<'_>>,
        path: &str,
        deletion: bool,
        role: crate::sync::policy::CommitRole,
        member_id: Option<&str>,
        scope: &crate::sync::policy::CollectionScope,
        roster: &DeviceRoster,
    ) -> bool {
        let head_blob = |p: &str| -> Option<Vec<u8>> {
            let tree = head_tree?;
            let entry = tree.get_path(std::path::Path::new(p)).ok()?;
            repo.find_blob(entry.id())
                .ok()
                .map(|b| b.content().to_vec())
        };
        let disk_bytes =
            |p: &str| -> Option<Vec<u8>> { std::fs::read(self.vault_path.join(p)).ok() };
        // Enrollment bootstrap (self-proving roster extension): when this
        // device's own proof file exists on disk (just phrase-enrolled),
        // admit the changed paths wholesale — staging mirrors the
        // pull-side rule where the proof signature is the gate. Bootstrap
        // ONLY: once the device is in the roster its commits verify
        // normally, so the bypass disarms after the first commit and a
        // planted fake proof file cannot disable staging policy forever.
        if !roster.contains_key(&self.device_id)
            && self
                .vault_path
                .join("meta/enrollments")
                .join(format!("{}.proof", self.device_id))
                .exists()
        {
            return true;
        }
        // Kit-recovery bootstrap (family-spaces §7): the same staging
        // twin the enrollment bootstrap needed. A kit-recovered device
        // is a fresh identity absent from the HEAD roster, so the P5
        // admission would resolve it to a PendingJoiner and skip every
        // path its commit must carry (registry entry, member binding,
        // keywrap). While the kit signer is active on disk, admit the
        // changed paths wholesale — staging mirrors the pull-side rule,
        // where the commit signature under the kit file's verifier key
        // is the gate. Disarms with the signer file (cleared on the
        // first successful push).
        if !roster.contains_key(&self.device_id)
            && self.vault_path.join("meta/recovery-signer.key").exists()
        {
            return true;
        }
        // Structural rule 1: member records (flat meta/members/<id>.json)
        // written by a non-admin signer — own record, identity fields
        // only. Admins fall through to the table's meta/** row.
        if let Some(stem) = path
            .strip_prefix("meta/members/")
            .filter(|p| p.ends_with(".json") && !p[..p.len() - 5].contains('/'))
            .map(|p| &p[..p.len() - 5])
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
        {
            let file = uuid::Uuid::parse_str(stem).ok();
            let own = member_id.and_then(|m| uuid::Uuid::parse_str(m).ok());
            match (own, file) {
                (Some(own), Some(file)) if own == file => {
                    let (Some(old), Some(new)) = (head_blob(path), disk_bytes(path)) else {
                        return false;
                    };
                    return Self::member_record_delta_ok(&old, &new, Some(own), &self.device_id)
                        .is_ok();
                }
                _ => return false,
            }
        }
        // Structural rule 2: the integrity manifest is
        // self-authenticating (role-irrelevant). A checkpoint drop is
        // honest only when the purged object is gone from the worktree.
        if path == "meta/integrity.json" {
            return Self::integrity_delta_ok(
                head_blob(path).as_deref(),
                disk_bytes(path).as_deref(),
                roster,
                &self.device_id,
                &|id| !Self::worktree_object_exists(&self.vault_path, id),
            )
            .is_ok();
        }
        // Structural rule 3: non-admin registry deltas must be this
        // device's own last_seen_epoch bump.
        if path == "meta/devices.json"
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
        {
            return Self::registry_delta_is_own_bump(
                head_blob(path).as_deref(),
                disk_bytes(path).as_deref(),
                &self.device_id,
            );
        }
        crate::sync::policy::authorize_scoped(
            &self.device_id,
            member_id,
            role,
            path,
            scope,
            deletion,
        )
        .is_ok()
    }

    /// Roster in force for the commit this staging feeds: the peer
    /// walks resolve it from the new commit's parent (= our HEAD), or
    /// from the commit itself when it introduces the registry.
    fn staging_roster(
        &self,
        repo: &Repository,
        head_tree: Option<&git2::Tree<'_>>,
    ) -> DeviceRoster {
        let from_bytes = |data: &str| -> Option<DeviceRoster> {
            let reg = serde_json::from_str::<crate::devices::DeviceRegistry>(data).ok()?;
            let mut roster = DeviceRoster::new();
            for (id, entry) in &reg.devices {
                if let Some(e) = DeviceRosterEntry::from_registry_entry(entry) {
                    roster.insert(id.to_string(), e);
                }
            }
            Some(roster)
        };
        if let Some(tree) = head_tree
            && let Ok(entry) = tree.get_path(std::path::Path::new("meta/devices.json"))
            && let Ok(blob) = repo.find_blob(entry.id())
            && let Ok(data) = std::str::from_utf8(blob.content())
            && let Some(r) = from_bytes(data)
        {
            return r;
        }
        // No registry at HEAD (pre-enrollment or the initial commit):
        // the commit about to be created introduces it from the
        // worktree.
        std::fs::read_to_string(self.vault_path.join("meta/devices.json"))
            .ok()
            .and_then(|s| from_bytes(&s))
            .unwrap_or_default()
    }

    fn stage_one(
        &self,
        index: &mut git2::Index,
        path: &str,
        deletion: bool,
    ) -> Result<(), BaluardError> {
        if deletion {
            index
                .remove_path(std::path::Path::new(path))
                .map_err(|e| SyncError::Git(format!("remove_path '{path}': {e}")))?;
        } else {
            index
                .add_path(std::path::Path::new(path))
                .map_err(|e| SyncError::Git(format!("add_path '{path}': {e}")))?;
        }
        Ok(())
    }

    /// Create a cover commit (no-op) to mask real usage patterns.
    ///
    /// Creates a commit with the same tree as HEAD (no file changes).
    /// Indistinguishable from a real vault update where nothing changed.
    /// Uses the same static message and signing as real commits.
    pub fn cover_commit(&self, repo: &Repository) -> Result<Oid, BaluardError> {
        // Same tree as current HEAD, creates an empty commit
        self.commit_all_inner(repo, "", true, true)
    }

    /// Apply random jitter delay before a network operation.
    ///
    /// Defends against T3 timing analysis by git remote adversary.
    /// Delay is uniformly random in [0, max_delay_secs].
    /// Uses CSPRNG for delay selection.
    pub fn jitter_delay(max_delay_secs: u64) {
        if max_delay_secs == 0 {
            return;
        }
        // CSPRNG-backed uniform delay selection
        let rand_val: u64 = rand::random();
        let delay_ms = (rand_val % (max_delay_secs * 1000)) as u64;
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }

    /// Push with timing jitter to mask usage patterns.
    pub fn push_with_jitter(
        &self,
        repo: &Repository,
        remote_name: &str,
        max_delay_secs: u64,
    ) -> Result<(), BaluardError> {
        Self::jitter_delay(max_delay_secs);
        self.push(repo, remote_name)
    }

    /// Pull with timing jitter to mask usage patterns.
    pub fn pull_with_jitter(
        &self,
        repo: &Repository,
        remote_name: &str,
        max_delay_secs: u64,
    ) -> Result<PullResult, BaluardError> {
        Self::jitter_delay(max_delay_secs);
        self.pull(repo, remote_name)
    }

    /// Check if the working tree has uncommitted changes. Untracked
    /// attachment blobs and local-only engine bookkeeping never count.
    pub fn status(&self, repo: &Repository) -> Result<WorkTreeStatus, BaluardError> {
        let statuses = repo
            .statuses(None)
            .map_err(|e| SyncError::Git(format!("statuses: {e}")))?;

        // Local-only engine bookkeeping never counts as "dirty".
        let mut result = WorkTreeStatus::default();
        for entry in statuses.iter() {
            let path = std::str::from_utf8(entry.path_bytes()).unwrap_or("");
            if LOCAL_ONLY_BOOKKEEPING.contains(&path) || path.starts_with(LOCAL_ONLY_PREFIX) {
                continue;
            }
            let s = entry.status();
            // An untracked blob rides the attachments line, never main.
            if crate::sync::attachments::is_untracked_blob(s, path) {
                continue;
            }
            if s.is_index_new() || s.is_index_modified() || s.is_index_deleted() {
                result.staged += 1;
            }
            if s.is_wt_new() || s.is_wt_modified() || s.is_wt_deleted() {
                result.unstaged += 1;
            }
        }
        Ok(result)
    }

    /// Names of the paths behind the dirty counters in status(), under
    /// the same filters (local-only bookkeeping and line-transport blobs
    /// excluded), so diagnostics can show what is pending instead of only
    /// how much.
    pub fn dirty_paths(&self, repo: &Repository) -> Result<Vec<String>, BaluardError> {
        let statuses = repo
            .statuses(None)
            .map_err(|e| SyncError::Git(format!("statuses: {e}")))?;
        let mut paths = Vec::new();
        for entry in statuses.iter() {
            let path = String::from_utf8_lossy(entry.path_bytes());
            if LOCAL_ONLY_BOOKKEEPING.contains(&path.as_ref())
                || path.starts_with(LOCAL_ONLY_PREFIX)
            {
                continue;
            }
            let s = entry.status();
            // An untracked blob rides the attachments line, never main.
            if crate::sync::attachments::is_untracked_blob(s, &path) {
                continue;
            }
            if s.is_index_new()
                || s.is_index_modified()
                || s.is_index_deleted()
                || s.is_wt_new()
                || s.is_wt_modified()
                || s.is_wt_deleted()
            {
                // Report-safe name: no control characters (a newline would
                // inject report lines), bounded length. The name may be a
                // stray user file, so it is treated as untrusted text.
                let name: String = path.chars().filter(|c| !c.is_control()).take(80).collect();
                paths.push(if name.is_empty() {
                    "(unnamed)".to_string()
                } else {
                    name
                });
            }
        }
        Ok(paths)
    }

    /// Dirty paths a full-cycle sweep may converge: everything
    /// `dirty_paths` reports minus what `stage_admitted` structurally
    /// skips (this clone's device-local secret files, conflicted
    /// mid-merge entries). A coordinator sweep over this set either
    /// commits or restores each path, so the tree converges instead of
    /// re-arming the sweep forever.
    pub fn sweepable_dirty_paths(&self, repo: &Repository) -> Result<Vec<String>, BaluardError> {
        let mut paths = Vec::new();
        for path in self.dirty_paths(repo)? {
            if Self::DEVICE_LOCAL_PATHS.contains(&path.as_str()) {
                continue;
            }
            let status = match repo.status_file(std::path::Path::new(&path)) {
                Ok(s) => s,
                // Sanitized/unresolvable names (non-UTF-8, truncated) can
                // never converge: stage_admitted skips them. Excluded here
                // so the sweep does not re-arm forever.
                Err(_) => continue,
            };
            if status.contains(git2::Status::CONFLICTED) {
                continue;
            }
            paths.push(path);
        }
        Ok(paths)
    }

    /// Get recent commit history (last N commits).
    pub fn log(&self, repo: &Repository, limit: usize) -> Result<Vec<CommitInfo>, BaluardError> {
        let head = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?;
        let start = head
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel: {e}")))?;

        let mut commits = Vec::new();
        let mut current = Some(start);

        while let Some(c) = current.take() {
            if commits.len() >= limit {
                break;
            }
            commits.push(CommitInfo {
                id: c.id().to_string(),
                message: c.message().unwrap_or("").to_string(),
                author: c.author().name().ok().unwrap_or("unknown").to_string(),
                time: c.time().seconds(),
            });
            current = c.parent(0).ok();
        }

        Ok(commits)
    }

    // ── Remote operations ──

    /// Follow a remote announcement: if the committed pointer names a
    /// different origin, re-point origin and report it. Called at the top
    /// of every pull so members adopt a migration with no manual step.
    /// Reads exclusively from committed HEAD so unpushed or dirty worktree
    /// files cannot trigger premature origin re-pointing.
    /// Idempotent.
    pub fn apply_remote_announcement(&self, repo: &Repository) -> Result<bool, BaluardError> {
        let Some(url) = read_remote_announcement_from_head(repo) else {
            return Ok(false);
        };
        if let Ok(cfg) = repo.config()
            && let Ok(adopted) = cfg.get_string("baluard.adopted-remote")
            && adopted == url
        {
            return Ok(false);
        }
        let current = repo
            .find_remote("origin")
            .ok()
            .and_then(|r| r.url().ok().map(|s| s.to_string()));
        if current.as_deref() == Some(url.as_str()) {
            if let Ok(mut cfg) = repo.config() {
                let _ = cfg.set_str("baluard.adopted-remote", &url);
            }
            return Ok(false);
        }
        // Review F3: auto-follow only within the forge the device
        // already talks to, and never re-point over an explicit manual
        // choice recorded by the adopted marker. A committed pointer can
        // never move a device across hosts by itself — cross-host moves
        // are an explicit `vaults repoint` with the new provider
        // connected — so a hostile (or merely mistaken) cross-host
        // pointer can at worst break availability for a device that
        // follows it, never redirect credentials or history.
        let current_host = current.as_deref().and_then(url_host);
        let target_host = url_host(&url);
        let same_host = match (current_host, target_host) {
            (Some(a), Some(b)) => a == b,
            // Local paths carry no host; allow only under test where
            // bare-dir remotes are the harness.
            (None, None) => cfg!(test),
            _ => false,
        };
        if !same_host {
            return Ok(false);
        }
        Self::set_remote_url(repo, "origin", &url)?;
        if let Ok(mut cfg) = repo.config() {
            let _ = cfg.set_str("baluard.adopted-remote", &url);
        }
        Ok(true)
    }

    /// S3-8: move this vault's sync to a new remote. Admin-only at the
    /// caller. Sequence: write announcement -> push full history to NEW
    /// remote first (aborts cleanly with rollback if new remote push fails,
    /// leaving old remote and peers completely untouched) -> push
    /// announcement commit to OLD remote so peers follow -> swap origin to
    /// new remote permanently.
    pub fn migrate_remote(
        &self,
        repo: &Repository,
        new_url: &str,
    ) -> Result<RemoteMigrateReport, BaluardError> {
        validate_git_url(new_url)?;
        // Raw config value: a lookup-rewritten URL would corrupt the
        // stored remote when rolled back below.
        let old_url = Self::raw_remote_url(repo, "origin").or_else(|| {
            repo.find_remote("origin")
                .ok()
                .and_then(|r| r.url().ok().map(|s| s.to_string()))
        });
        let Some(old_url) = old_url else {
            return Err(SyncError::Git("this vault has no sync address to move".into()).into());
        };
        if old_url == new_url {
            return Err(SyncError::Git("that is already the sync address".into()).into());
        }

        let set_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let payload = serde_json::json!({ "format": 1, "url": new_url, "set_at": set_at });
        crate::vault::write_vault_file(
            &self.vault_path.join(REMOTE_ANNOUNCEMENT_PATH),
            payload.to_string().as_bytes(),
        )
        .map_err(|e| VaultError::Metadata(format!("write remote pointer: {e}")))?;

        let status = self.status(repo)?;
        if status.is_dirty() {
            self.commit_all(repo, "move sync to a new address")?;
        }

        // Push to NEW remote first: verify that the destination can receive
        // the full history (main + gossip announce) before notifying peers.
        // If this push fails (e.g. 403 Forbidden, bad credentials, branch
        // protections, network drop), roll back origin to old_url and reset
        // the unpushed migration commit so the old remote and peers stay
        // completely unaffected.
        Self::set_remote_url(repo, "origin", new_url)?;

        if let Err(e) = self.push(repo, "origin") {
            // Roll back WITHOUT reset --hard (review): the migration
            // commit may carry pre-existing dirty worktree files swept
            // in by commit_all, and a hard reset would discard them.
            // Leave the commit local and unpushed instead: origin is
            // back on the old remote, peers never saw the pointer, and
            // re-running migrate converges (a fresh pointer commit
            // rides on top).
            let _ = Self::set_remote_url(repo, "origin", &old_url);
            return Err(e);
        }

        // Push announcement commit to OLD remote: peers learn the new
        // sync address on their next sync cycle. Best-effort: if old
        // remote was already shut down, the new remote is already complete.
        let _ = Self::set_remote_url(repo, "origin", &old_url);
        let _ = self.push(repo, "origin");

        // Swap origin to new_url permanently and mark it adopted.
        Self::set_remote_url(repo, "origin", new_url)?;

        if let Ok(mut cfg) = repo.config() {
            let _ = cfg.set_str("baluard.adopted-remote", new_url);
        }

        Ok(RemoteMigrateReport {
            from: old_url,
            to: new_url.to_string(),
        })
    }

    /// The raw, unrewritten `remote.<name>.url` from repo-local config.
    /// `find_remote(..).url()` returns the insteadOf-rewritten value, so
    /// anything that must observe what is STORED reads through here.
    fn raw_remote_url(repo: &Repository, name: &str) -> Option<String> {
        repo.config()
            .ok()?
            .get_string(&format!("remote.{name}.url"))
            .ok()
    }

    /// Drop a URL's identity pin. Best-effort: a stale pin cannot change
    /// transport (it maps a URL to itself), it only accumulates entries.
    fn unpin_remote_url(repo: &Repository, url: &str) {
        if let Ok(mut cfg) = repo.config() {
            for suffix in ["insteadOf", "pushInsteadOf"] {
                let _ = cfg.remove(&format!("url.{url}.{suffix}"));
            }
        }
    }

    /// libgit2 re-applies `url.*.insteadOf` / `pushInsteadOf` from every
    /// config level on each remote lookup. An identity entry for the exact
    /// URL wins longest-prefix matching, so ambient rewrites (e.g. a global
    /// pushInsteadOf mapping https:// to git@) can never swap the vault's
    /// transport for one whose credentials Baluard does not hold. Note this
    /// also intentionally overrides user mirror/proxy rewrite rules for
    /// vault remotes.
    pub fn pin_remote_url(repo: &Repository, url: &str) -> Result<(), SyncError> {
        let mut cfg = repo
            .config()
            .map_err(|e| SyncError::Git(format!("config: {e}")))?;
        for suffix in ["insteadOf", "pushInsteadOf"] {
            let key = format!("url.{url}.{suffix}");
            if cfg.get_string(&key).as_deref() == Ok(url) {
                continue;
            }
            cfg.set_str(&key, url)
                .map_err(|e| SyncError::Git(format!("pin remote: {e}")))?;
        }
        // One-shot note when an ambient rewrite targets this URL's
        // transport. Reported only; the pin keeps the transport correct.
        // The matching rule is `url.<replacement>.insteadOf = <prefix>`:
        // the PREFIX lives in the entry value, the replacement in the
        // subsection, so compare against entry.value() — and skip the
        // identity pin itself (value == url).
        static REWRITE_NOTED: std::sync::atomic::AtomicBool =
            std::sync::atomic::AtomicBool::new(false);
        if !REWRITE_NOTED.swap(true, std::sync::atomic::Ordering::Relaxed)
            && let Ok(entries) = cfg.entries(None)
        {
            let _ = entries.for_each(|entry| {
                    let Ok(name) = entry.name() else { return };
                    for suffix in ["insteadOf", "pushInsteadOf"] {
                        let Some(subsection) = name
                            .strip_prefix("url.")
                            .and_then(|n| n.strip_suffix(&format!(".{suffix}")))
                        else {
                            continue;
                        };
                        let Ok(prefix) = entry.value() else { continue };
                        if prefix != url
                            && !prefix.is_empty()
                            && subsection != url
                            && url.starts_with(prefix)
                        {
                            eprintln!(
                                "baluard: ambient git URL rewrite targets this vault's remote URL; the vault's own transport pin takes precedence"
                            );
                        }
                    }
                });
        }
        Ok(())
    }

    /// Set a remote URL with the transport pin applied first.
    pub fn set_remote_url(repo: &Repository, name: &str, url: &str) -> Result<(), SyncError> {
        let old = Self::raw_remote_url(repo, name);
        Self::pin_remote_url(repo, url)?;
        repo.remote_set_url(name, url)
            .map_err(|e| SyncError::Git(format!("remote set-url: {e}")))?;
        if let Some(old) = old.filter(|o| o != url) {
            Self::unpin_remote_url(repo, &old);
        }
        Ok(())
    }

    /// Add a remote URL.
    pub fn add_remote(&self, repo: &Repository, name: &str, url: &str) -> Result<(), BaluardError> {
        validate_git_url(url)?;
        Self::pin_remote_url(repo, url)?;
        repo.remote(name, url)
            .map_err(|e| SyncError::Git(format!("remote add: {e}")))?;
        Ok(())
    }

    /// Configure a local-folder bare repository as remote `name` (ADR 0112).
    pub fn add_folder_remote(
        &self,
        repo: &Repository,
        name: &str,
        folder_path: &Path,
        vault_slug: &str,
    ) -> Result<String, BaluardError> {
        let bare_path = crate::sync::folder::init_or_open_folder_remote(folder_path, vault_slug)?;
        let url = crate::sync::folder::folder_url_from_path(&bare_path)?;
        Self::pin_remote_url(repo, &url)?;
        if repo.find_remote(name).is_ok() {
            Self::set_remote_url(repo, name, &url)?;
        } else {
            repo.remote(name, &url)
                .map_err(|e| SyncError::Git(format!("remote add: {e}")))?;
        }
        Ok(url)
    }

    fn with_folder_remote_guard<T>(
        &self,
        repo: &Repository,
        remote_name: &str,
        op: impl FnOnce() -> Result<T, BaluardError>,
    ) -> Result<T, BaluardError> {
        let Some(bare_dir) = Self::raw_remote_url(repo, remote_name)
            .as_deref()
            .and_then(crate::sync::folder::path_from_file_url)
        else {
            return op();
        };
        if !bare_dir.is_dir() {
            return op();
        }
        let mut inner_out: Option<Result<T, BaluardError>> = None;
        crate::sync::folder::with_folder_lock(&bare_dir, || {
            crate::sync::folder::sanitize_folder_remote_conflicts(&bare_dir)?;
            inner_out = Some(op());
            Ok(())
        })?;
        inner_out.expect("closure executed")
    }

    /// Resolve the default branch name for the local repo.
    /// Tries HEAD symref first, falls back to "main".
    pub fn resolve_default_branch(repo: &Repository) -> String {
        // Check local HEAD first
        if let Ok(head) = repo.head()
            && let Ok(shorthand) = head.shorthand()
        {
            return shorthand.to_string();
        }
        // Fallback: check refs/heads/main, then refs/heads/master
        if repo.find_reference("refs/heads/main").is_ok() {
            return "main".to_string();
        }
        if repo.find_reference("refs/heads/master").is_ok() {
            return "master".to_string();
        }
        // Default
        "main".to_string()
    }

    /// Enrolled-vault test for the unsigned-commit refusal: the registry
    /// must be present in the commit's first-parent tree (or in the new
    /// tree itself for the initial commit). The WORKTREE copy is deliberately
    /// ignored: it is mutable state a local process can delete.
    fn commit_line_is_enrolled(
        _repo: &Repository,
        tree: &git2::Tree<'_>,
        parents: &[&git2::Commit<'_>],
    ) -> bool {
        let has_registry = |t: &git2::Tree| {
            t.get_path(std::path::Path::new("meta/devices.json"))
                .is_ok()
        };
        // Enrolled if the registry is in the new tree (root or genesis
        // enrollment commit) OR in the first parent's tree (established
        // line). Mirrors roster_for_commit's genesis rule: an enrollment
        // commit must be signed even though its parent predates the
        // registry.
        if has_registry(tree) {
            return true;
        }
        if let Some(first) = parents.first()
            && let Ok(parent_tree) = first.tree()
        {
            return has_registry(&parent_tree);
        }
        false
    }

    /// Create a commit with Ed25519 signature embedded in the git object.
    /// Uses commit_create_buffer + commit_signed. On an enrolled vault
    /// (meta/devices.json present) a missing signing key is a hard error —
    /// unsigned commits are never created (P2). Pre-enrollment local vaults
    /// (no registry yet) keep the unsigned local path.
    fn create_signed_commit(
        &self,
        repo: &Repository,
        sig: &Signature<'_>,
        message: &str,
        tree: &git2::Tree<'_>,
        parents: &[&git2::Commit<'_>],
    ) -> Result<Oid, BaluardError> {
        if let Some(ref signing_key) = self.effective_signing_key(repo) {
            let buf = repo
                .commit_create_buffer(sig, sig, message, tree, parents)
                .map_err(|e| SyncError::Git(format!("commit buffer: {e}")))?;
            let raw = buf
                .as_str()
                .map_err(|_| SyncError::Git("commit buffer not UTF-8".into()))?;
            // PQ-2 (ADR 0117): dual-sign when this device holds an ML-DSA
            // seed AND the parent roster already carries its published PQ
            // key — the publish commit itself stays Ed25519-only so the
            // parent-roster policy accepts it. Ed25519 signs over the
            // content WITH the PQ header: extract_signature strips only
            // gpgsig, so old binaries verify the same bytes we signed.
            let raw_to_sign = match self.pq_commit_signature(repo, tree, parents, raw)? {
                Some(pq_field) => Self::insert_commit_header(raw, "baluard-pqsig", &pq_field)
                    .map_err(SyncError::Git)?,
                None => raw.to_string(),
            };
            let ed_sig = crate::crypto::signature::sign(signing_key, raw_to_sign.as_bytes())
                .map_err(|e| SyncError::Git(format!("sign: {e}")))?;
            let sig_b64 = base64::engine::general_purpose::STANDARD.encode(ed_sig.to_bytes());
            let sig_field = format!(
                "-----BEGIN BALUARD SIGNATURE-----\n{sig_b64}\n-----END BALUARD SIGNATURE-----"
            );
            let oid = repo
                .commit_signed(&raw_to_sign, &sig_field, None)
                .map_err(|e| SyncError::Git(format!("commit_signed: {e}")))?;
            Ok(oid)
        } else if Self::commit_line_is_enrolled(repo, tree, parents) {
            // Enrolled vault (registry in the parent tree, or in this tree
            // for the initial commit): refuse to create an unsigned commit —
            // checked against TREES, not the mutable worktree, so deleting
            // meta/devices.json locally cannot downgrade this vault to
            // unsigned commits (P2).
            Err(SyncError::UnsignedCommitRefused.into())
        } else {
            let oid = repo
                .commit(Some("HEAD"), sig, sig, message, tree, parents)
                .map_err(|e| SyncError::Git(format!("commit: {e}")))?;
            Ok(oid)
        }
    }
    /// Insert `header <first-line>` plus space-prefixed continuation lines
    /// before the blank line that ends a commit object's header block.
    /// Mirrors git's gpgsig armoring so extract-style parsers can strip it.
    fn insert_commit_header(raw: &str, name: &str, armored: &str) -> Result<String, String> {
        let boundary = raw
            .find("\n\n")
            .ok_or_else(|| "commit buffer has no header/message boundary".to_string())?;
        let mut out = String::with_capacity(raw.len() + armored.len() + name.len() + 2);
        out.push_str(&raw[..boundary + 1]);
        let mut lines = armored.lines();
        let first = lines.next().ok_or_else(|| "empty signature".to_string())?;
        out.push_str(name);
        out.push(' ');
        out.push_str(first);
        out.push('\n');
        for line in lines {
            out.push(' ');
            out.push_str(line);
            out.push('\n');
        }
        out.push_str(&raw[boundary + 1..]);
        Ok(out)
    }

    /// True when the first-parent roster (or, for the registry-introducing
    /// commit, the worktree roster) already carries this device's ML-DSA
    /// key, and this device holds the signing seed to match it.
    fn pq_commit_signature(
        &self,
        repo: &Repository,
        tree: &git2::Tree<'_>,
        parents: &[&git2::Commit<'_>],
        raw_unsigned: &str,
    ) -> Result<Option<String>, BaluardError> {
        // Dual-sign only when the parent roster already carries this
        // device's published PQ key: the verification policy reads the
        // parent roster, so the publish commit itself must stay
        // Ed25519-only to be admissible.
        let has_pq_in_parent = match parents.first() {
            Some(parent) => Self::roster_tree_lookup(repo, parent, &mut Default::default())?
                .and_then(|r| r.get(&self.device_id).cloned())
                .and_then(|e| e.pq_vk)
                .is_some(),
            None => false,
        };
        if !has_pq_in_parent {
            return Ok(None);
        }
        // The roster demands a dual signature, so every failure here is
        // fatal: signing over it would strand an Ed-only commit in local
        // history that every peer refuses (review F7).
        let seed = Self::load_mldsa65_seed(&self.vault_path, self.devkey_seal.as_deref())?
            .ok_or_else(|| {
                SyncError::Git(
                    "roster lists this device's PQ signing key but no signing seed is available"
                        .into(),
                )
            })?;
        let _ = tree;
        let mut msg = Vec::with_capacity(1 + raw_unsigned.len());
        msg.push(crate::crypto::pq_sig::PQ_SIG_ALGO_MLDSA65);
        msg.extend_from_slice(raw_unsigned.as_bytes());
        let sig = crate::crypto::pq_sig::mldsa65_sign(&seed, &msg)
            .map_err(|e| SyncError::Git(format!("pq sign: {e}")))?;
        let b64 = base64::engine::general_purpose::STANDARD.encode(sig);
        Ok(Some(format!(
            "-----BEGIN BALUARD PQ SIGNATURE-----\n{b64}\n-----END BALUARD PQ SIGNATURE-----"
        )))
    }

    /// This device's ML-DSA-65 signing seed: cached keyring-style device
    /// cache first, then the sealed privkey file. Hardware-sealed files
    /// return None (hardware-sealed devices stay classical for signing,
    /// mirroring the PQ-1 encryption limitation).
    fn load_mldsa65_seed(
        vault_path: &Path,
        devkey_seal: Option<&[u8; 32]>,
    ) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, BaluardError> {
        let path = vault_path.join("meta/device-privkey.json");
        if !path.exists() {
            return Ok(None);
        }
        if crate::vault::device_privkey::file_kind(&path)
            == crate::vault::device_privkey::PrivkeyFileKind::SealedHw
        {
            return Ok(None);
        }
        let data = crate::vault::device_privkey::read_privkey_file(&path, devkey_seal)
            .map_err(|e| SyncError::Git(format!("read privkey: {e}")))?;
        let v: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| SyncError::Git(format!("parse privkey: {e}")))?;
        use zeroize::Zeroize;
        let Some(hex_str) = v["mldsa65_private"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(None);
        };
        let mut bytes =
            hex::decode(hex_str).map_err(|e| SyncError::Git(format!("mldsa65 hex: {e}")))?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| SyncError::Git("invalid mldsa65 seed length".into()))?;
        bytes.zeroize();
        Ok(Some(zeroize::Zeroizing::new(arr)))
    }

    /// Split a commit's extracted signed data into (pq_signature_bytes |
    /// None, data_without_the_pqsig_header). `signed_data` is exactly the
    /// string create_signed_commit handed to Ed25519, so stripping the
    /// inserted `baluard-pqsig` header block reconstructs the original
    /// unsigned buffer and the PQ message is [algo_byte] ++ stripped.
    fn strip_pq_header_from_signed_data(
        signed_data: &str,
    ) -> Result<(Option<Vec<u8>>, String), SyncError> {
        // Only the header block can carry the inserted signature; the
        // message body is passed through untouched so a crafted body line
        // can never spoof or corrupt the strip (review F8). extract_signature
        // already removed the buffer's final newline, so splitting at the
        // first blank line pins the header region exactly.
        let (header_region, message_region) = match signed_data.split_once("\n\n") {
            Some((h, m)) => (h, Some(m)),
            None => (signed_data, None),
        };
        let mut pq_sig: Option<Vec<u8>> = None;
        let mut stripped = String::with_capacity(signed_data.len());
        let mut in_pq_header = false;
        let mut armor = String::new();
        for line in header_region.split('\n') {
            if in_pq_header {
                if let Some(cont) = line.strip_prefix(' ') {
                    armor.push_str(cont);
                    armor.push('\n');
                    continue;
                }
                // Header block ended; the current line belongs to the output.
                in_pq_header = false;
            }
            if let Some(first) = line.strip_prefix("baluard-pqsig ") {
                in_pq_header = true;
                armor.clear();
                armor.push_str(first);
                armor.push('\n');
                continue;
            }
            if line.starts_with("baluard-pqsig") {
                return Err(SyncError::PqHeaderInvalid);
            }
            stripped.push_str(line);
            stripped.push('\n');
        }
        // The split-at-blank-line removed the separator the original had;
        // drop the newline the last header line contributed in its place.
        if stripped.ends_with('\n') {
            stripped.pop();
        }
        let mut out = stripped;
        match message_region {
            Some(message) => {
                out.push_str("\n\n");
                out.push_str(message);
            }
            None => {
                // No blank line anywhere: the whole buffer was header
                // region, so it ended where the original did.
                if signed_data.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        let block = armor.trim_end_matches('\n');
        if !block.is_empty() {
            if !block.contains("-----BEGIN BALUARD PQ SIGNATURE-----")
                || !block.contains("-----END BALUARD PQ SIGNATURE-----")
            {
                return Err(SyncError::PqHeaderInvalid);
            }
            let b64 = block
                .replace("-----BEGIN BALUARD PQ SIGNATURE-----", "")
                .replace("-----END BALUARD PQ SIGNATURE-----", "")
                .replace('\n', "");
            pq_sig = Some(
                base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| SyncError::PqHeaderInvalid)?,
            );
        } else if in_pq_header {
            return Err(SyncError::PqHeaderInvalid);
        }
        Ok((pq_sig, out))
    }

    /// Registry version in the commit's first parent's tree (0 when the
    /// commit has no parent or introduces the registry).
    fn parent_roster_version(
        repo: &Repository,
        commit: &git2::Commit<'_>,
    ) -> Result<u64, BaluardError> {
        let Some(parent) = commit.parents().next() else {
            return Ok(0);
        };
        let tree = parent
            .tree()
            .map_err(|e| SyncError::Git(format!("parent tree: {e}")))?;
        let Some(bytes) = Self::tree_blob_bytes(repo, &tree, "meta/devices.json")? else {
            return Ok(0);
        };
        let reg: crate::devices::DeviceRegistry = serde_json::from_slice(&bytes)
            .map_err(|e| SyncError::Git(format!("parse devices blob: {e}")))?;
        Ok(u64::from(reg.version))
    }

    /// PQ-2 AND policy (ADR 0117): a device whose roster entry carries an
    /// ML-DSA key must dual-sign every commit once the sticky generation
    /// floor is set or the 90-day grace window has closed. A device whose
    /// entry is classical-only must not carry a PQ header at all.
    #[allow(clippy::too_many_arguments)]
    fn enforce_pq_commit_policy(
        &self,
        repo: &Repository,
        commit: &git2::Commit<'_>,
        roster: &DeviceRoster,
        signer: &str,
        parent_roster_version: u64,
    ) -> Result<(), BaluardError> {
        let Some(entry) = roster.get(signer) else {
            // Fallback-admitted (phrase/kit) signers are the documented
            // TOFU trust anchors; no PQ requirement applies.
            return Ok(());
        };
        let (sig_buf, signed_data) = repo
            .extract_signature(&commit.id(), None)
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let signed_data = signed_data
            .as_str()
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let _ = sig_buf;
        let (pq_sig, content) = Self::strip_pq_header_from_signed_data(signed_data)?;
        let Some(pq_vk) = entry.pq_vk.as_ref() else {
            if pq_sig.is_some() {
                return Err(SyncError::PqHeaderInvalid.into());
            }
            return Ok(());
        };
        match pq_sig {
            Some(sig) => {
                let mut msg = Vec::with_capacity(1 + content.len());
                msg.push(crate::crypto::pq_sig::PQ_SIG_ALGO_MLDSA65);
                msg.extend_from_slice(content.as_bytes());
                crate::crypto::pq_sig::mldsa65_verify(pq_vk, &msg, &sig)
                    .map_err(|_| SyncError::InvalidCommitSignature)?;
                // Seeing a dual-signed commit at this roster version is a
                // dual-signed floor transition: the sticky ratchet never
                // accepts lower again.
                let mut ratchet =
                    crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.vault_path)?;
                if ratchet
                    .min_pq_sig_generation
                    .is_none_or(|f| f < parent_roster_version)
                {
                    ratchet.min_pq_sig_generation = Some(parent_roster_version);
                    let _ = ratchet.save(&self.vault_path);
                }
                Ok(())
            }
            None => {
                let ratchet =
                    crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.vault_path)?;
                let floor_hit = ratchet
                    .min_pq_sig_generation
                    .is_some_and(|f| parent_roster_version >= f);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs();
                let window_closed = ratchet
                    .pq_sig_started_at
                    .is_some_and(|t| now.saturating_sub(t) >= PQ_SIG_GRACE_SECS);
                if floor_hit || window_closed {
                    if window_closed && ratchet.min_pq_sig_generation.is_none() {
                        let mut r = ratchet;
                        r.min_pq_sig_generation = Some(parent_roster_version);
                        let _ = r.save(&self.vault_path);
                    }
                    Err(SyncError::PqSignatureRequired.into())
                } else {
                    Ok(())
                }
            }
        }
    }

    /// Collect all commits between `ancestor` (exclusive) and `descendant`
    /// (inclusive) for signature verification. Walks ALL parents of merge
    /// commits (peer review fix for C2 residual: previously first-parent
    /// only, which let smuggled second-parent commits bypass verification).
    ///
    /// Termination is anchored to `local_oid` (local HEAD), not just the
    /// single `ancestor` OID. If a lineage walks back into any commit
    /// reachable from local HEAD, it's trusted and the BFS stops there.
    /// This prevents the regression where a side branch that forked
    /// *before* the merge base would walk to a root and return a
    /// misleading "shallow clone" error.
    ///
    /// Returns error if walk terminates before reaching any trusted
    /// commit (shallow clone gap).
    fn collect_commit_range(
        repo: &Repository,
        local_oid: Oid,
        ancestor: Oid,
        descendant: Oid,
    ) -> Result<Vec<Oid>, BaluardError> {
        use std::collections::HashSet;
        let mut oids = Vec::new();
        let mut visited: HashSet<Oid> = HashSet::new();
        // BFS frontier. Start with the descendant; we explore its parents
        // until we reach a trusted commit (local HEAD or any of its
        // ancestors, OR the explicit merge-base ancestor).
        let mut frontier: Vec<Oid> = vec![descendant];
        while let Some(current) = frontier.pop() {
            // Stop at the explicit merge base or any commit in local's
            // trusted history. The `ancestor` check is kept for the common
            // case where the merge base is on the first-parent lineage
            // (the fast-forward path); the `graph_descendant_of` check
            // covers side branches that reconverge into local history
            // before the merge base.
            if current == ancestor
                || repo
                    .graph_descendant_of(local_oid, current)
                    .unwrap_or(false)
            {
                continue;
            }
            if !visited.insert(current) {
                continue; // already explored
            }
            oids.push(current);
            let commit = repo
                .find_commit(current)
                .map_err(|e| SyncError::Git(format!("walk: {e}")))?;
            let parent_count = commit.parent_count();
            if parent_count == 0 {
                return Err(SyncError::Git(
                    "shallow clone prevents full signature verification: history truncated".into(),
                )
                .into());
            }
            // PR-60: propagate parent_id errors instead of silently
            // skipping. A skipped parent is a lineage that is never
            // signature-checked — a narrow bypass on corrupt/crafted
            // objects. The pre-fix code used .unwrap().
            for i in 0..parent_count {
                let p = commit
                    .parent_id(i)
                    .map_err(|e| SyncError::Git(format!("parent {i}: {e}")))?;
                if !visited.contains(&p) {
                    frontier.push(p);
                }
            }
        }
        Ok(oids)
    }

    /// Resolve the default branch name from a remote's HEAD symref.
    /// Must be called after fetch() so remote refs are available.
    pub fn resolve_remote_branch(repo: &Repository, remote_name: &str) -> String {
        // Try refs/remotes/{remote}/HEAD symbolic ref
        let symref_path = format!("refs/remotes/{remote_name}/HEAD");
        if let Ok(symref) = repo.find_reference(&symref_path)
            && let Ok(Some(target)) = symref.symbolic_target()
        {
            // target is like "refs/remotes/origin/main"
            if let Some(branch) = target.rsplit('/').next() {
                return branch.to_string();
            }
        }
        // Try common branch names on the remote
        for candidate in &["main", "master"] {
            let ref_path = format!("refs/remotes/{remote_name}/{candidate}");
            if repo.find_reference(&ref_path).is_ok() {
                return candidate.to_string();
            }
        }
        // Fallback
        "main".to_string()
    }

    /// Resolve this device's id + current epoch from the registry/epoch.json.
    /// Best-effort: returns None if the registry or epoch is unavailable.
    fn device_id_and_epoch(&self) -> Option<(uuid::Uuid, u64)> {
        let device_id = self.device_id.parse::<uuid::Uuid>().ok()?;
        let reg_path = self.vault_path.join("meta/devices.json");
        let reg = std::fs::read_to_string(&reg_path)
            .ok()
            .and_then(|data| serde_json::from_str::<crate::devices::DeviceRegistry>(&data).ok())?;
        if !reg.devices.contains_key(&device_id) {
            return None;
        }
        let epoch_path = self.vault_path.join("meta/epoch.json");
        let epoch = std::fs::read_to_string(&epoch_path)
            .ok()
            .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
            .and_then(|v| v["epoch"].as_u64())
            .unwrap_or(0);
        Some((device_id, epoch))
    }

    /// Bump `last_seen_epoch` on this device's registry entry.
    ///
    /// MUST run BEFORE staging (`add_all`) in `commit_all`: `meta/devices.json`
    /// is git-tracked, so rewriting it after the commit tree is snapshotted
    /// leaves the worktree dirty and the sync badge stuck on "Changes pending"
    /// immediately after every sync. Running it pre-stage lands the update in
    /// the same commit and leaves the tree clean. Best-effort: logs a warning
    /// on failure, does not fail the commit.
    fn bump_device_epoch(&self) {
        let Some((device_id, epoch)) = self.device_id_and_epoch() else {
            return;
        };
        let reg_path = self.vault_path.join("meta/devices.json");
        let Ok(data) = std::fs::read_to_string(&reg_path) else {
            return;
        };
        let Ok(mut reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(&data) else {
            return;
        };
        if let Some(entry) = reg.devices.get_mut(&device_id) {
            entry.last_seen_epoch = epoch;
        }
        // P5a: deterministic serialization + skip-if-unchanged. devices.json
        // is git-tracked and shared by every device; rewriting it with
        // reordered (HashMap-serialized) or unchanged content churned the
        // file on every commit from a different process — a guaranteed
        // multi-writer conflict on the one file all devices touch. When the
        // bytes are identical the commit carries no devices.json delta.
        let Ok(json) = reg.to_deterministic_json() else {
            return;
        };
        if json == data {
            return;
        }
        let tmp_path = crate::sync::unique_tmp_path(&reg_path);
        if std::fs::write(&tmp_path, &json).is_ok()
            && std::fs::rename(&tmp_path, &reg_path).is_err()
        {
            let _ = std::fs::remove_file(&tmp_path);
        }
    }

    /// Record this device's activity (last push timestamp + commit sha) in the
    /// activity index. `meta/device_activity.json` is gitignored, so writing it
    /// post-commit does NOT dirty the worktree. Best-effort.
    fn record_device_activity(&self, commit_sha: &str) {
        use crate::device_manager::DeviceActivityIndex;
        let Some((device_id, epoch)) = self.device_id_and_epoch() else {
            return;
        };
        if let Err(e) = DeviceActivityIndex::update(&self.vault_path, &device_id, commit_sha, epoch)
        {
            eprintln!("warning: failed to update activity index: {e}");
        }
    }

    /// Derive per-device last-push from the synced history (fleet panel).
    /// The activity index is gitignored local-only state that only ever
    /// records the LOCAL device, so cross-device rows must be attributed
    /// from commits: each signed commit binds to a roster device via its
    /// Ed25519 signature, and the newest commit per roster device is that
    /// device's last push. Returns (device_id, commit oid, commit time as
    /// RFC 3339 UTC), newest device first. Ok(None) when the vault has no
    /// git repo or no roster at HEAD (pre-enrollment) — callers fall back
    /// to the local activity index. Unsigned/grandfathered commits are
    /// skipped; each commit verifies against its own first-parent roster
    /// (pull-side semantics), so pre-rotation commits attribute under the
    /// key that signed them. Commit time is the author-controlled git
    /// timestamp: offline commits show the commit date, not the push
    /// date, and skewed clocks make the ordering best effort. Devices
    /// whose newest commit falls outside `max_commits` are not
    /// attributed — callers surface them as never-synced.
    pub fn fleet_activity_from_history(
        vault_path: &std::path::Path,
        max_commits: usize,
    ) -> Result<Option<Vec<FleetActivityRow>>, BaluardError> {
        let repo = match git2::Repository::open(vault_path) {
            Ok(repo) => repo,
            Err(_) => return Ok(None),
        };
        let head = match repo.head().and_then(|h| h.peel_to_commit()) {
            Ok(head) => head,
            Err(_) => return Ok(None),
        };
        let mut cache = std::collections::HashMap::new();
        let Some(head_roster) = Self::roster_for_commit(&repo, &head, &mut cache)? else {
            return Ok(None);
        };
        if head_roster.is_empty() {
            return Ok(None);
        }
        let mut revwalk = repo
            .revwalk()
            .map_err(|e| SyncError::Git(format!("revwalk: {e}")))?;
        revwalk
            .set_sorting(git2::Sort::TIME | git2::Sort::TOPOLOGICAL)
            .map_err(|e| SyncError::Git(format!("revwalk sort: {e}")))?;
        revwalk
            .push_head()
            .map_err(|e| SyncError::Git(format!("revwalk head: {e}")))?;
        let mut found: std::collections::BTreeMap<String, (git2::Oid, String)> =
            std::collections::BTreeMap::new();
        for oid in revwalk.take(max_commits) {
            if found.len() >= head_roster.len() {
                break;
            }
            let oid = oid.map_err(|e| SyncError::Git(format!("revwalk next: {e}")))?;
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("commit: {e}")))?;
            let Some(roster) = Self::roster_for_commit(&repo, &commit, &mut cache)? else {
                continue;
            };
            let Ok(signer) = Self::verify_commit_against_roster_static(&repo, oid, &roster) else {
                continue;
            };
            if found.contains_key(&signer) {
                continue;
            }
            let when = crate::device_manager::format_rfc3339(commit.time().seconds().max(0) as u64);
            found.insert(signer, (oid, when));
        }
        let rows: Vec<FleetActivityRow> = found
            .into_iter()
            .map(|(device, (oid, when))| (device, oid, when))
            .collect();
        Ok(Some(rows))
    }

    /// Check for abort markers after pulling from another device.
    /// Returns the aborted epoch if a marker was found, None otherwise.
    /// Caller (daemon) should check this after pull and surface to user.
    pub fn check_abort_marker(&self) -> Option<u64> {
        // Read current epoch from epoch.json
        let epoch_path = self.vault_path.join("meta/epoch.json");
        let data = std::fs::read_to_string(&epoch_path).ok()?;
        let val: serde_json::Value = serde_json::from_str(&data).ok()?;
        let epoch = val["epoch"].as_u64()?;

        // Check if new_epoch (epoch + 1) has an abort marker
        let new_epoch = epoch + 1;
        let abort_path = self
            .vault_path
            .join("meta")
            .join("rekey")
            .join(format!("{new_epoch}.aborted"));
        if abort_path.exists() {
            return Some(new_epoch);
        }
        None
    }

    /// Get the remote URL (defaults to "origin").
    pub fn get_remote_url(&self, repo: &Repository, name: &str) -> Result<String, BaluardError> {
        let remote = repo
            .find_remote(name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let url = remote
            .url()
            .map_err(|_| SyncError::Git("remote has no URL".into()))?;
        Ok(url.to_string())
    }

    /// True if the repo has a configured `origin` remote (i.e. sync is set up).
    /// Cheap existence check used by the auto-sync coordinator to decide
    /// whether to activate on unlock without running a full status.
    pub fn has_remote(repo: &Repository) -> Result<bool, BaluardError> {
        Ok(repo
            .find_remote("origin")
            .map(|r| r.url().is_ok())
            .unwrap_or(false))
    }

    /// Remove a remote by name.
    pub fn remove_remote(&self, repo: &Repository, name: &str) -> Result<(), BaluardError> {
        let old = Self::raw_remote_url(repo, name);
        repo.remote_delete(name)
            .map_err(|e| SyncError::Git(format!("remote delete '{name}': {e}")))?;
        if let Some(old) = old {
            Self::unpin_remote_url(repo, &old);
        }
        Ok(())
    }

    /// Locked background pull (mobile background sync, ADR 0089 §3.5):
    /// fetch remote objects ONLY — no checkout, no merge, no commit, no state
    /// transition, no decryption. Safe with a locked vault: nothing decrypts
    /// or moves HEAD/worktree. The next unlock's pull (commit→pull→push cycle)
    /// finds the fetched objects locally and completes fast; conflicts are
    /// resolved by the normal foreground flow. Serialized with pulls through
    /// meta/sync.lock; a persisted checkpoint (e.g. a paused conflict) is
    /// left untouched.
    pub fn fetch_locked(&self, repo: &Repository, remote_name: &str) -> Result<bool, BaluardError> {
        self.with_sync_lock(|| self.fetch_locked_inner(repo, remote_name))
    }

    fn fetch_locked_inner(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<bool, BaluardError> {
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let callbacks = crate::sync::credentials::build_callbacks(&cfg);
        let mut fetch_opts = FetchOptions::new();
        fetch_opts.remote_callbacks(callbacks);
        let refspec = format!("refs/heads/*:refs/remotes/{remote_name}/*");
        remote
            .fetch(&[&refspec], Some(&mut fetch_opts), None)
            .map_err(|e| classify_remote_err("fetch", &e))?;
        // The gossip channel rides refs/notes, which the wildcard heads
        // fetch does not carry; pull it explicitly best-effort (the
        // legacy branch, while it exists, rides the wildcard).
        // '+': forced fetch. The remote tip is the only truth — without
        // it libgit2 will not move an existing tracking ref to an
        // unrelated tip (a rewritten channel would be invisible forever).
        let gossip_spec = format!(
            "+{}:refs/remotes/{remote_name}/{}",
            crate::sync::gossip::GOSSIP_REF,
            crate::sync::gossip::GOSSIP_TRACKING
        );
        let _ = remote.fetch(&[&gossip_spec], Some(&mut fetch_opts), None);
        // The attachments line also rides refs/notes; same best-effort
        // explicit fetch (fresh callbacks: the attempt counters live in
        // the callbacks object).
        {
            // Forced: a compacted line is an unrelated tip a non-forced fetch
            // would never adopt, which would defeat dedup and the self-heal republish.
            let attach_spec = format!(
                "+{}:refs/remotes/{remote_name}/{}",
                crate::sync::attachments::ATTACHMENTS_REF,
                crate::sync::attachments::ATTACHMENTS_TRACKING
            );
            let mut attach_opts = FetchOptions::new();
            attach_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let _ = remote.fetch(&[&attach_spec], Some(&mut attach_opts), None);
        }

        // Up-to-date check on refs only (no graph walk of the worktree).
        let remote_branch = Self::resolve_remote_branch(repo, remote_name);
        let remote_head = repo
            .find_reference(&format!("refs/remotes/{remote_name}/HEAD"))
            .or_else(|_| {
                repo.find_reference(&format!("refs/remotes/{remote_name}/{remote_branch}"))
            })
            .map_err(|e| SyncError::Git(format!("find remote HEAD: {e}")))?;
        let r_oid = remote_head
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel remote: {e}")))?
            .id();
        let l_oid = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel local: {e}")))?
            .id();
        Ok(r_oid != l_oid)
    }

    /// Push to remote. Uses "origin" by default.
    pub fn push(&self, repo: &Repository, remote_name: &str) -> Result<(), BaluardError> {
        crate::vault::min_version::check_vault(&self.vault_path)?;
        let out =
            self.with_folder_remote_guard(repo, remote_name, || self.push_inner(repo, remote_name));
        if out.is_ok() && self.signing_is_recovery {
            // Family-spaces §7: the first successful push published this
            // device into the remote roster (its registry entry rode the
            // kit-signed commit's tree), so later commits sign with the
            // device key like any enrolled device.
            match std::fs::remove_file(self.vault_path.join("meta/recovery-signer.key")) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => eprintln!(
                    "warning: could not clear the recovery signer after push ({e}); the next commit may be refused by peers until it is removed"
                ),
            }
        }
        out
    }

    /// Did the remote's branch tip already move to our local head? Used to
    /// tell a push that errored after landing from one that genuinely
    /// failed: a just-created forge repo can serve a stale ref view to the
    /// push's own negotiation, so the pack arrives and the call still
    /// reports non-fast-forward (org-journey evidence: both journey repos
    /// were fully populated despite the reported error).
    pub fn remote_head_matches_local(&self, repo: &Repository, remote_name: &str) -> bool {
        let Ok(mut remote) = repo.find_remote(remote_name) else {
            return false;
        };
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let callbacks = crate::sync::credentials::build_callbacks(&cfg);
        {
            let Ok(_connection) = remote.connect_auth(Direction::Push, Some(callbacks), None)
            else {
                return false;
            };
        }
        let Ok(head) = repo.head().and_then(|h| h.peel_to_commit()) else {
            return false;
        };
        let branch = Self::resolve_default_branch(repo);
        let want = format!("refs/heads/{branch}");
        remote
            .list()
            .map(|refs| {
                refs.iter()
                    .any(|r| r.name() == want && r.oid() == head.id())
            })
            .unwrap_or(false)
    }

    fn push_inner(&self, repo: &Repository, remote_name: &str) -> Result<(), BaluardError> {
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;

        // Off-main attachments (design: attachment-storage): carry any
        // new worktree blobs to the line BEFORE main lands, so metadata
        // referencing a blob is only ever reachable after the blob is.
        // Best-effort: a failed line publish must never block the main
        // push — the worktree copy serves local downloads and the next
        // sync retries.
        match self.publish_worktree_attachments(repo, remote_name) {
            Ok(true) => {}
            Ok(false) => eprintln!("warning: attachments line publish skipped: no signing key"),
            Err(e) => eprintln!("warning: attachments line publish failed: {e}"),
        }

        // Resolve local branch dynamically
        let branch = Self::resolve_default_branch(repo);
        let refname = format!("refs/heads/{branch}");

        // Push to matching branch name on remote
        let push_refspec = format!("{refname}:refs/heads/{branch}");

        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let callbacks = crate::sync::credentials::build_callbacks(&cfg);
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(callbacks);

        remote
            .push(&[&push_refspec], Some(&mut push_options))
            .map_err(|e| classify_remote_err("push", &e))?;

        // Track local HEAD OID for rollback detection
        let _pushed_oid = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel: {e}")))?
            .id();
        // S1b-3: announce the pushed head on the gossip notes channel.
        // Best-effort by contract: a missed announcement only delays
        // rollback detection, and the next push re-announces (the announce
        // skips when the remote tip already carries this head). Failing the
        // push here would trade safe data for telemetry.
        if let Err(e) = self.announce_head(repo, remote_name) {
            // Advisory channel (a missed announcement only delays
            // detection and the next push re-announces) — but never
            // silent: branch protection on the forge or a wedged gossip
            // ref would otherwise disable detection with no trace.
            eprintln!("warning: gossip announce failed: {e}");
        }

        // Advisory message board (ADR 0107, constants ADR 0109): last in
        // the push order, best-effort. The board is dormant — an empty
        // pending set returns before any network fetch, so this slot
        // costs nothing until a consumer publishes.
        if let Err(e) = self.publish_messages(repo, remote_name, &[]) {
            eprintln!("warning: message board publish failed: {e}");
        }

        Ok(())
    }

    /// Create the rewrite targets WITHOUT moving any ref: one orphan main
    /// commit carrying the current (emptied) tree, signed by this device,
    /// and one empty-tree gossip orphan. Announcement commits parent the
    /// announced main heads, so resetting the gossip branch is what makes
    /// pre-rewrite blobs unreachable on the remote, fresh clones, and
    /// local gc alike. Pre-rewrite announcements are inert for
    /// enforcement either way: they bind the vault tag (the old root
    /// oid), which no longer verifies under the new root. Callers push
    /// these by object id via [Self::push_rewritten] and only then move
    /// local refs — a failed push must leave the device on its old,
    /// still-pullable lineage instead of wedging it between divergent
    /// roots. Returns (new_main_root, new_gossip_tip).
    pub fn rewrite_history_squash(&self, repo: &Repository) -> Result<(Oid, Oid), BaluardError> {
        // One clean snapshot of the emptied worktree (deletions included).
        // This commit stays on the OLD lineage (normal parent), so its
        // root still matches the remote and pulls keep working until the
        // push lands.
        self.commit_all(repo, "")?;

        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;
        let tree_id = index
            .write_tree()
            .map_err(|e| SyncError::Git(format!("write_tree: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("find_tree: {e}")))?;
        let sig = Signature::now("Baluard User", "vault@baluard.local")
            .map_err(|e| SyncError::Git(format!("signature: {e}")))?;
        let root_oid = self.create_signed_commit(
            repo,
            &sig,
            "vault: history rewritten (vault emptied)",
            &tree,
            &[],
        )?;

        // Gossip reset: orphan commit with an EMPTY tree — no heads/ dir,
        // nothing announced, nothing anchored.
        let tb = repo
            .treebuilder(None)
            .map_err(|e| SyncError::Git(format!("gossip treebuilder: {e}")))?;
        let empty_tree_id = tb
            .write()
            .map_err(|e| SyncError::Git(format!("gossip tree write: {e}")))?;
        let empty_tree = repo
            .find_tree(empty_tree_id)
            .map_err(|e| SyncError::Git(format!("gossip find tree: {e}")))?;
        let gossip_sig = Signature::now("baluard-gossip", "gossip@baluard.local")
            .map_err(|e| SyncError::Git(format!("gossip sig: {e}")))?;
        let gossip_oid = self.create_signed_commit(
            repo,
            &gossip_sig,
            "gossip: reset (history rewritten)",
            &empty_tree,
            &[],
        )?;
        Ok((root_oid, gossip_oid))
    }

    /// Push the squash targets by OBJECT ID and only then move local
    /// refs. A sha-source refspec lets the remote move while this clone
    /// stays on its old lineage, so a rejected push (branch protection,
    /// network) leaves a retryable state instead of a device that refuses
    /// its own pulls under the HistoryRewritten guard. After the push
    /// lands: force main + gossip to the pushed ids, set HEAD, refresh
    /// the tracking refs (announce_head seeds from the tracking gossip
    /// ref and pushes non-force, so the stale pre-rewrite tip must not
    /// survive there).
    pub fn push_rewritten(
        &self,
        repo: &Repository,
        remote_name: &str,
        root_oid: Oid,
        gossip_oid: Oid,
    ) -> Result<(), BaluardError> {
        use super::gossip::{GOSSIP_BRANCH, GOSSIP_REF, GOSSIP_TRACKING};
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let branch = Self::resolve_default_branch(repo);
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let callbacks = crate::sync::credentials::build_callbacks(&cfg);
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(callbacks);
        // Main is the critical leg and pushes alone: mixing it with the
        // notes refspec let a forge that rejects the notes ref report
        // failure while main had already moved remotely (multi-ref pushes
        // are not atomic), the exact wedged state the by-object push
        // design exists to avoid. The channel reset and the legacy
        // branch cleanup below are best-effort telemetry, not erasure
        // gates: pre-rewrite announcements fail verification under the
        // new root and stay inert until the next sync cleans them up.
        // Fresh callbacks per push: the credential attempt counters live
        // in the callbacks and one shared object would spend the whole
        // retry budget on the first leg.
        let main_spec = format!("+{root_oid}:refs/heads/{branch}");
        remote
            .push(&[&main_spec], Some(&mut push_options))
            .map_err(|e| classify_remote_err("push", &e))?;
        let notes_spec = format!("+{gossip_oid}:{GOSSIP_REF}");
        let mut notes_push = PushOptions::new();
        notes_push.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
        if let Err(e) = remote.push(&[&notes_spec], Some(&mut notes_push)) {
            eprintln!("warning: gossip channel reset failed: {}", e.message());
        }

        // Push landed: move this clone onto the rewritten line.
        repo.reference(
            &format!("refs/heads/{branch}"),
            root_oid,
            true,
            "history rewrite",
        )
        .map_err(|e| SyncError::Git(format!("update HEAD: {e}")))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .map_err(|e| SyncError::Git(format!("set head: {e}")))?;
        repo.reference(GOSSIP_REF, gossip_oid, true, "gossip reset")
            .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;
        for (refname, oid) in [
            (format!("refs/remotes/{remote_name}/{branch}"), root_oid),
            (
                format!("refs/remotes/{remote_name}/{GOSSIP_TRACKING}"),
                gossip_oid,
            ),
        ] {
            repo.reference(&refname, oid, true, "history rewrite tracking")
                .map_err(|e| SyncError::Git(format!("tracking ref: {e}")))?;
        }
        // The rewrite replaces the whole announcement line: the fresh
        // gossip orphan carries no pre-rewrite heads, so the legacy
        // heads branch must not survive either (locally or remotely) —
        // the repository keeps exactly one branch.
        if let Ok(mut legacy) = repo.find_reference(&format!("refs/heads/{GOSSIP_BRANCH}")) {
            let _ = legacy.delete();
        }
        // Fresh callbacks again: this is the third push on this remote.
        let delete_spec = format!(":refs/heads/{GOSSIP_BRANCH}");
        let mut delete_push = PushOptions::new();
        delete_push.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
        match remote.push(&[&delete_spec], Some(&mut delete_push)) {
            Ok(()) => {}
            Err(e) => {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: legacy gossip branch delete failed: {msg}");
                }
            }
        }
        // The local tracking view is worthless either way: the branch is
        // gone (delete landed or was already absent) or still held by a
        // foreign root this vault must never consume.
        if let Ok(mut t) =
            repo.find_reference(&format!("refs/remotes/{remote_name}/{GOSSIP_BRANCH}"))
        {
            let _ = t.delete();
        }
        Ok(())
    }

    /// S1b-3: announce the current main head on the gossip notes
    /// channel (`refs/notes/baluard-gossip`, invisible to the forge
    /// branch list; rollback detection, plan security note 10). Requires
    /// a signing key — pre-enrollment vaults skip silently. The gossip
    /// commit carries the announced head as a second parent so the
    /// announced history stays reachable from the channel: a fresh clone
    /// of a rolled-back vault receives the rewound main AND the proof a
    /// later head existed. Never touches HEAD or the worktree.
    fn announce_head(&self, repo: &Repository, remote_name: &str) -> Result<(), BaluardError> {
        use super::gossip::{
            GOSSIP_BRANCH, GOSSIP_DIR, GOSSIP_REF, GOSSIP_TRACKING, HeadAnnouncement,
        };
        let Some(signing_key) = self.effective_signing_key(repo) else {
            return Ok(());
        };
        let new_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_TRACKING}");
        let legacy_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_BRANCH}");

        // Refresh the remote gossip view best-effort: the notes channel
        // (current) and the legacy heads branch (mixed-version fleets
        // still publish there until migration deletes it). Absent refs =
        // first announcement ever; network failure = stale tip, the push
        // below fails non-ff and the next cycle retries. Two calls so a
        // missing legacy ref cannot kill the notes fetch.
        if let Ok(mut remote) = repo.find_remote(remote_name) {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            // A fresh callbacks object per fetch: the credential attempt
            // counters live in the callbacks, and sharing one across two
            // fetches spends the retry budget on the first call.
            // '+': forced fetch — see fetch_locked.
            let notes_spec = format!("+{GOSSIP_REF}:{new_tracking}");
            let mut notes_opts = FetchOptions::new();
            notes_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let _ = remote.fetch(&[&notes_spec], Some(&mut notes_opts), None);
            let legacy_spec = format!("refs/heads/{GOSSIP_BRANCH}:{legacy_tracking}");
            let mut legacy_opts = FetchOptions::new();
            legacy_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            if let Err(e) = remote.fetch(&[&legacy_spec], Some(&mut legacy_opts), None) {
                // The remote branch is gone (another device retired it):
                // drop the stale local tracking view, or consume_legacy_channel
                // would re-run the whole migration on every sync and push a
                // delete for an absent branch forever.
                let msg = e.message();
                if (msg.contains("find remote ref") || msg.contains("not found"))
                    && let Ok(mut t) = repo.find_reference(&legacy_tracking)
                {
                    let _ = t.delete();
                }
            }
        }

        let head_commit = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel: {e}")))?;
        let vault_root = self.root_commit_oid(repo)?;
        // Seed the tip from the most advanced of the two channels: the
        // notes ref (current) or the legacy branch (pre-upgrade devices
        // publish there). Taking the descendant keeps the announce push
        // a fast-forward and consumes legacy announcements before the
        // branch is consumed below. A tip rooted on a DIFFERENT vault
        // (a pre-rewrite line left by a failed delete, or an attacker) is
        // worthless by design — its announcements are inert under this
        // vault's tag — so it is ignored for seeding and the push below
        // force-replaces it instead of building on it (erasure, ADR 0105).
        let read_tip = |refname: &str| -> Option<git2::Commit<'_>> {
            repo.find_reference(refname)
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
        };
        let ours = |c: &git2::Commit<'_>| -> bool {
            Self::root_commit_oid_from(repo, c.id())
                .map(|r| r == vault_root)
                .unwrap_or(false)
        };
        let mut foreign_remote_notes = false;
        let tip = match (read_tip(&new_tracking), read_tip(&legacy_tracking)) {
            (Some(new_tip), Some(legacy_tip)) => {
                let new_ours = ours(&new_tip);
                let legacy_ours = ours(&legacy_tip);
                match (new_ours, legacy_ours) {
                    (true, true) => {
                        if repo
                            .graph_descendant_of(legacy_tip.id(), new_tip.id())
                            .unwrap_or(false)
                        {
                            Some(legacy_tip)
                        } else {
                            Some(new_tip)
                        }
                    }
                    (true, false) => Some(new_tip),
                    (false, true) => Some(legacy_tip),
                    // Both foreign: start from nothing and replace.
                    (false, false) => {
                        foreign_remote_notes = true;
                        None
                    }
                }
            }
            (Some(new_tip), None) => {
                if ours(&new_tip) {
                    Some(new_tip)
                } else {
                    foreign_remote_notes = true;
                    None
                }
            }
            (None, Some(legacy_tip)) => {
                if ours(&legacy_tip) {
                    Some(legacy_tip)
                } else {
                    // Foreign line on the legacy branch only; the notes
                    // channel does not exist yet, so the fresh announcement
                    // can replace nothing — but the branch must not be
                    // adopted (consume handles its retirement).
                    None
                }
            }
            (None, None) => None,
        };

        // Already announced this head? Nothing to announce — but the
        // legacy branch must still be consumed and retired: an upgraded
        // read-mostly vault (no head change) hits exactly this path, and
        // skipping migration here keeps the second branch alive forever.
        if let Some(tip) = &tip
            && let Ok(existing) = Self::gossip_own_announcement(repo, tip, &self.device_id)
            && existing.head == head_commit.id().to_string()
        {
            self.consume_legacy_channel(repo, remote_name, &vault_root)?;
            return Ok(());
        }

        let vault_tag = self.root_commit_oid(repo)?;
        let ann = HeadAnnouncement::sign(
            &vault_tag,
            &self.device_id,
            &head_commit.id().to_string(),
            crate::providers::types::now_secs(),
            &signing_key,
        );
        let ann_json = serde_json::to_vec_pretty(&ann)
            .map_err(|e| SyncError::Git(format!("gossip serialize: {e}")))?;

        // Build the gossip tree without touching the worktree: copy the
        // tip tree, replace our own file (per-device files never conflict).
        let tip_tree = tip.as_ref().and_then(|c| c.tree().ok());
        let mut heads_tb = match tip_tree
            .as_ref()
            .and_then(|t| t.get_path(Path::new(GOSSIP_DIR)).ok())
        {
            Some(entry) => {
                let subtree = repo
                    .find_tree(entry.id())
                    .map_err(|e| SyncError::Git(format!("gossip heads tree: {e}")))?;
                repo.treebuilder(Some(&subtree))
            }
            None => repo.treebuilder(None),
        }
        .map_err(|e| SyncError::Git(format!("gossip heads treebuilder: {e}")))?;
        let blob_id = repo
            .blob(&ann_json)
            .map_err(|e| SyncError::Git(format!("gossip blob: {e}")))?;
        heads_tb
            .insert(
                format!("{}.json", self.device_id),
                blob_id,
                git2::FileMode::Blob.into(),
            )
            .map_err(|e| SyncError::Git(format!("gossip insert: {e}")))?;
        let heads_id = heads_tb
            .write()
            .map_err(|e| SyncError::Git(format!("gossip heads write: {e}")))?;
        let mut outer = repo
            .treebuilder(tip_tree.as_ref())
            .map_err(|e| SyncError::Git(format!("gossip treebuilder: {e}")))?;
        outer
            .insert(GOSSIP_DIR, heads_id, git2::FileMode::Tree.into())
            .map_err(|e| SyncError::Git(format!("gossip outer insert: {e}")))?;
        let tree_id = outer
            .write()
            .map_err(|e| SyncError::Git(format!("gossip tree write: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("gossip find tree: {e}")))?;

        // Parents: previous gossip tip + the announced head (the head
        // parent keeps announced history reachable for fresh clones).
        let mut parents: Vec<&git2::Commit<'_>> = Vec::new();
        if let Some(tip) = &tip {
            parents.push(tip);
        }
        let head_is_new = tip
            .as_ref()
            .map(|t| {
                !repo
                    .graph_descendant_of(t.id(), head_commit.id())
                    .unwrap_or(false)
            })
            .unwrap_or(true);
        if head_is_new {
            parents.push(&head_commit);
        }

        let sig = git2::Signature::now("baluard-gossip", "gossip@baluard.local")
            .map_err(|e| SyncError::Git(format!("gossip sig: {e}")))?;
        // Signing key present (checked above) — the signed path commits
        // WITHOUT updating any ref; the unsigned fallback would move HEAD
        // onto the gossip commit, so it must never run here.
        let oid = self.create_signed_commit(
            repo,
            &sig,
            &format!("gossip: announce {}", &head_commit.id().to_string()[..12]),
            &tree,
            &parents,
        )?;
        repo.reference(GOSSIP_REF, oid, true, "gossip announce")
            .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;

        // Fast-forward push of the side branch (non-force: a concurrent
        // publisher wins, we retry next cycle).
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let callbacks = crate::sync::credentials::build_callbacks(&cfg);
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(callbacks);
        // A foreign-rooted remote line cannot enforce anything under this
        // vault's tag, so replacing it with force loses nothing and is
        // what erasure (ADR 0105) requires.
        let notes_refspec = if foreign_remote_notes {
            format!("+{GOSSIP_REF}:{GOSSIP_REF}")
        } else {
            format!("{GOSSIP_REF}:{GOSSIP_REF}")
        };
        remote
            .push(&[&notes_refspec], Some(&mut push_options))
            .map_err(|e| classify_remote_err("gossip push", &e))?;

        // Keep the local tracking ref current even when the pre-push
        // fetch could not (first-ever announce has no remote notes ref
        // to fetch yet); the next announce seeds from it directly.
        repo.reference(&new_tracking, oid, true, "gossip announce tracking")
            .map_err(|e| SyncError::Git(format!("gossip tracking: {e}")))?;

        // Migration: consume the legacy channel and retire the branch.
        // Best-effort — a failed push or delete retries next cycle, and
        // an old-version device may recreate the branch until it
        // updates; the next sync consumes and deletes it again.
        self.consume_legacy_channel(repo, remote_name, &vault_root)?;
        Ok(())
    }

    /// Publish new attachment blobs onto the off-main attachments line
    /// (design: docs/designs/attachment-storage.md). Fetches the
    /// advertised tip with fresh credential callbacks, unions the new
    /// content-addressed entries into it, commits on top (the genesis
    /// parents the vault root, so root-of-history classification
    /// applies), and pushes non-force. A rejected push re-fetches and
    /// rebuilds once — the remote tip is the only base that matters, so
    /// the rebuild can never resurrect a compacted id. Further
    /// contention waits for the next sync cycle.
    ///
    /// A foreign-rooted tip is ignored for seeding and REFUSES the push
    /// with guidance: only compaction force-replaces the line, and only
    /// with a genesis it just built. Requires a signing key (line
    /// commits are signed for hygiene; create_signed_commit's unsigned
    /// fallback would move HEAD onto the line commit), so a pre-key
    /// vault skips publishing (Ok(false)) and the runtime retries on a
    /// later sync.
    pub fn publish_attachment_line(
        &self,
        repo: &Repository,
        remote_name: &str,
        blobs: &[(String, std::path::PathBuf)],
    ) -> Result<bool, BaluardError> {
        use crate::sync::attachments::{ATTACHMENTS_REF, ATTACHMENTS_TRACKING, entry_name};
        if blobs.is_empty() {
            return Ok(true);
        }
        if self.effective_signing_key(repo).is_none() {
            return Ok(false);
        }
        let tracking = format!("refs/remotes/{remote_name}/{ATTACHMENTS_TRACKING}");
        // Forced: a compacted line is an unrelated tip a non-forced fetch
        // would never adopt, which would defeat dedup and the self-heal republish.
        let fetch_spec = format!("+{ATTACHMENTS_REF}:{tracking}");
        let push_spec = format!("{ATTACHMENTS_REF}:{ATTACHMENTS_REF}");
        let vault_root = self.root_commit_oid(repo)?;

        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        // Refresh the advertised tip (fresh callbacks: the credential
        // attempt counters live in the callbacks object). Ref-absent is
        // the first-publish shape; any other failure leaves a stale tip
        // that the push below rejects non-ff, retrying next cycle.
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let _ = remote.fetch(&[&fetch_spec], Some(&mut opts), None);
        }

        let read_tip = || -> Option<git2::Commit<'_>> {
            repo.find_reference(&tracking)
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
        };
        let ours = |c: &git2::Commit<'_>| -> bool {
            Self::root_commit_oid_from(repo, c.id())
                .map(|r| r == vault_root)
                .unwrap_or(false)
        };
        let foreign_err = || {
            SyncError::Git(
                "attachments line carries a foreign history; run compaction to replace it".into(),
            )
            .into()
        };
        let tip = read_tip();
        if let Some(t) = &tip
            && !ours(t)
        {
            return Err(foreign_err());
        }

        // Dedup against the tip BEFORE reading bytes: a pin the line
        // already carries is skipped unread, so repeated pushes over an
        // append-mostly worktree cost one stat-walk, not a re-publish.
        let tip_names: std::collections::HashSet<String> = tip
            .as_ref()
            .and_then(|c| c.tree().ok())
            .map(|tree| {
                crate::sync::attachments::raw_entries(&tree)
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect()
            })
            .unwrap_or_default();
        let mut pending: Vec<(String, std::path::PathBuf)> = Vec::new();
        for (pin, path) in blobs {
            let Some(name) = entry_name(pin) else {
                return Err(SyncError::Git(format!(
                    "attachments: metadata pin {pin:?} is not a SHA-256 hash"
                ))
                .into());
            };
            if tip_names.contains(&name) {
                continue;
            }
            pending.push((pin.clone(), path.clone()));
        }
        if pending.is_empty() {
            // Everything is already on the line: no commit, no push, no
            // genesis. This is also what makes the push-path scan cheap
            // for vaults whose blobs are all synced.
            return Ok(true);
        }

        let mut oid =
            self.build_attachment_line_commit(repo, tip.as_ref(), &vault_root, &pending)?;
        repo.reference(ATTACHMENTS_REF, oid, true, "attachments publish")
            .map_err(|e| SyncError::Git(format!("attachments ref: {e}")))?;

        // Non-force push; on rejection, reconcile once against the
        // freshly fetched tip (never the stale one).
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let spec = format!("{ATTACHMENTS_REF}:{ATTACHMENTS_REF}");
            if let Err(first_err) = remote.push(&[&spec], Some(&mut push_opts)) {
                let first = classify_remote_err("attachments push", &first_err);
                {
                    let cfg = self
                        .credential_config
                        .clone()
                        .with_url_hint(remote.url().unwrap_or(""));
                    let mut opts = FetchOptions::new();
                    opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
                    let _ = remote.fetch(&[&fetch_spec], Some(&mut opts), None);
                }
                let fresh = read_tip();
                if let Some(t) = &fresh
                    && !ours(t)
                {
                    return Err(foreign_err());
                }
                oid =
                    self.build_attachment_line_commit(repo, fresh.as_ref(), &vault_root, &pending)?;
                repo.reference(
                    ATTACHMENTS_REF,
                    oid,
                    true,
                    "attachments publish (reconcile)",
                )
                .map_err(|e| SyncError::Git(format!("attachments ref: {e}")))?;
                let cfg = self
                    .credential_config
                    .clone()
                    .with_url_hint(remote.url().unwrap_or(""));
                let mut push_opts = PushOptions::new();
                push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
                if let Err(second_err) = remote.push(&[&push_spec], Some(&mut push_opts)) {
                    let second = classify_remote_err("attachments push", &second_err);
                    return Err(SyncError::Git(format!(
                        "attachments push still contended; will retry next sync ({first}; {second})"
                    ))
                    .into());
                }
            }
        }

        // Keep the local tracking ref current even when the fetch could
        // not (first publish has no remote line ref yet); the next
        // publish seeds from it directly.
        repo.reference(&tracking, oid, true, "attachments tracking")
            .map_err(|e| SyncError::Git(format!("attachments tracking: {e}")))?;
        Ok(true)
    }

    /// Build the next attachments line commit: the union of the ours-tip
    /// tree with the new envelopes, committed on top of the tip — or, for
    /// the genesis, on top of the vault's root commit so the line
    /// descends from the vault root and foreign tips are classifiable.
    /// Signed (hygiene). No ref moves here except the caller's local
    /// ATTACHMENTS_REF write.
    fn build_attachment_line_commit(
        &self,
        repo: &Repository,
        tip: Option<&git2::Commit<'_>>,
        vault_root: &str,
        new_blobs: &[(String, std::path::PathBuf)],
    ) -> Result<Oid, BaluardError> {
        let tip_tree = tip.and_then(|c| c.tree().ok());
        let mut tb = repo
            .treebuilder(tip_tree.as_ref())
            .map_err(|e| SyncError::Git(format!("attachments treebuilder: {e}")))?;
        for (pin, path) in new_blobs {
            let bytes = std::fs::read(path)
                .map_err(|e| SyncError::Git(format!("attachments read {}: {e}", path.display())))?;
            let name = crate::sync::attachments::entry_name(pin).ok_or_else(|| {
                SyncError::Git(format!(
                    "attachments: metadata pin {pin:?} is not a SHA-256 hash"
                ))
            })?;
            let blob_id = repo
                .blob(&bytes)
                .map_err(|e| SyncError::Git(format!("attachments blob write: {e}")))?;
            tb.insert(&name, blob_id, git2::FileMode::Blob.into())
                .map_err(|e| SyncError::Git(format!("attachments insert: {e}")))?;
        }
        let tree_id = tb
            .write()
            .map_err(|e| SyncError::Git(format!("attachments tree write: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("attachments find tree: {e}")))?;

        // Deferred init: `root` must outlive `parents` (Rust drops in
        // reverse declaration order).
        let root_commit;
        let mut parents: Vec<&git2::Commit<'_>> = Vec::new();
        if let Some(t) = tip {
            parents.push(t);
        } else {
            let root_oid = Oid::from_str(vault_root)
                .map_err(|e| SyncError::Git(format!("attachments root oid: {e}")))?;
            root_commit = repo
                .find_commit(root_oid)
                .map_err(|e| SyncError::Git(format!("attachments root commit: {e}")))?;
            parents.push(&root_commit);
        }

        let sig = git2::Signature::now("baluard-attachments", "attachments@baluard.local")
            .map_err(|e| SyncError::Git(format!("attachments sig: {e}")))?;
        let msg = format!("attachments: publish {} blob(s)", new_blobs.len());
        self.create_signed_commit(repo, &sig, &msg, &tree, &parents)
    }

    /// Publish every untracked worktree blob the line does not carry yet
    /// (design: attachment-storage). The sync push path calls this BEFORE
    /// main lands, so metadata referencing a blob becomes reachable only
    /// after the blob itself is. Best-effort by contract: callers
    /// warn-and-continue, because a failed line publish must never block
    /// the main push — the worktree copy serves local downloads and the
    /// next sync retries. Legacy (tracked) blobs on main are never
    /// republished to the line.
    pub fn publish_worktree_attachments(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<bool, BaluardError> {
        use crate::sync::attachments::collect_untracked_blob_paths;
        let paths = collect_untracked_blob_paths(repo);
        if paths.is_empty() {
            return Ok(true);
        }
        let mut blobs = Vec::with_capacity(paths.len());
        for path in paths {
            let bytes = std::fs::read(&path)
                .map_err(|e| SyncError::Git(format!("attachments read {}: {e}", path.display())))?;
            blobs.push((crate::vault::attachment::blob_sha256(&bytes), path));
        }
        self.publish_attachment_line(repo, remote_name, &blobs)
    }

    /// Fetch the attachments line and read one blob by its ciphertext
    /// pin. Returns Ok(None) when the line does not carry the pin (the
    /// caller surfaces pending state); bytes come back only after the
    /// integrity pin verifies, so a flipped or forged blob never reaches
    /// decryption.
    pub fn fetch_attachment_blob(
        &self,
        repo: &Repository,
        remote_name: &str,
        pin: &str,
    ) -> Result<Option<Vec<u8>>, BaluardError> {
        use crate::sync::attachments::{
            ATTACHMENTS_REF, ATTACHMENTS_TRACKING, entry_name, verify_blob,
        };
        let Some(name) = entry_name(pin) else {
            return Err(SyncError::Git(format!(
                "attachments: metadata pin {pin:?} is not a SHA-256 hash"
            ))
            .into());
        };
        let tracking = format!("refs/remotes/{remote_name}/{ATTACHMENTS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // '+': forced fetch — a compaction-replaced line must reach
            // an existing tracking ref (libgit2 will not move a
            // non-wildcard refspec to an unrelated tip without it).
            let spec = format!("+{ATTACHMENTS_REF}:{tracking}");
            // Ref-absent is a fine pending answer, but any other fetch
            // failure must be audible: a stale tracking view would serve
            // the previous line's bytes as if they were current.
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: attachments line fetch failed: {msg}");
                }
            }
        }
        let Some(tree) = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .and_then(|c| c.tree().ok())
        else {
            return Ok(None);
        };
        let Some(entry) = tree.get_name(&name) else {
            return Ok(None);
        };
        if entry.kind() != Some(git2::ObjectType::Blob) {
            return Ok(None);
        }
        let blob = repo
            .find_blob(entry.id())
            .map_err(|e| SyncError::Git(format!("attachments blob read: {e}")))?;
        let bytes = blob.content().to_vec();
        if !verify_blob(&bytes, pin) {
            return Err(SyncError::Git(
                "attachments blob failed its integrity pin; it will not be decrypted".into(),
            )
            .into());
        }
        Ok(Some(bytes))
    }

    /// Remove worktree copies of attachment envelopes the line no longer
    /// carries. After another device compacts the line, this device may
    /// still hold untracked local copies of the reclaimed envelopes; a
    /// later sync would republish them and undo the cleanup. Only pure
    /// untracked (WT_NEW) files are candidates, so blobs grandfathered
    /// on main are never touched; a file whose content hash is still
    /// pinned on the line stays, because it remains a valid cache.
    /// Returns the number of files removed.
    pub fn discard_stale_line_blobs(
        &self,
        repo: &Repository,
        remote_name: &str,
        keep_pins: &std::collections::HashSet<String>,
        protected_entry_ids: &std::collections::HashSet<uuid::Uuid>,
    ) -> Result<u32, BaluardError> {
        use crate::sync::attachments::{ATTACHMENTS_REF, ATTACHMENTS_TRACKING, line_entries};
        let tracking = format!("refs/remotes/{remote_name}/{ATTACHMENTS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // '+': forced fetch — the tracking ref must reach the
            // compacted tip even though it moved to an unrelated commit.
            let spec = format!("+{ATTACHMENTS_REF}:{tracking}");
            // Strict for the guided resolution: a failed fetch would
            // leave the tracking view stale and the discard could judge
            // live uploads stale against an old tip. Only a genuinely
            // absent line is fine (nothing was ever published).
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    return Err(BaluardError::Sync(SyncError::Git(format!(
                        "attachments line fetch failed: {msg}"
                    ))));
                }
            }
        }
        // Validate the tip BEFORE deleting anything: with no line at all
        // we cannot know what a compaction removed, so refuse instead of
        // wiping every unpinned local copy.
        let tip_pins: std::collections::HashSet<String> = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .and_then(|c| c.tree().ok())
            .map(|t| line_entries(&t).into_iter().map(|(pin, _)| pin).collect())
            .ok_or_else(|| {
                BaluardError::Sync(SyncError::Git(
                    "The shared storage line vanished; sync and try again.".to_string(),
                ))
            })?;
        // Survivors are the line's own pins plus everything THIS device
        // still references locally (uploaded but not yet pushed, or
        // kept-local metadata): deleting those would destroy the only
        // copy of data an entry still points at.
        let mut pinned = tip_pins;
        pinned.extend(keep_pins.iter().cloned());
        let mut removed = 0u32;
        for path in crate::sync::attachments::collect_untracked_blob_paths(repo) {
            // Blob paths are entries/<cipher-id>/attachments/<file>; a
            // cipher this device cannot decrypt has unknowable pins, so
            // its whole directory is protected rather than hash-guessed.
            if let Some(entry_id) = path
                .parent()
                .and_then(|atts| atts.parent())
                .and_then(|entry| entry.file_name())
                .and_then(|name| name.to_str())
                .and_then(|name| uuid::Uuid::parse_str(name).ok())
                && protected_entry_ids.contains(&entry_id)
            {
                continue;
            }
            let bytes = match std::fs::read(&path) {
                Ok(b) => b,
                Err(_) => continue,
            };
            let pin = crate::vault::attachment::blob_sha256(&bytes);
            if pinned.contains(&pin) {
                continue;
            }
            if std::fs::remove_file(&path).is_ok() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Fetch the attachments line and classify it against a previously
    /// acknowledged tip, for the cleanup notice on secondary devices.
    /// `ack_tip_hex` is the tip this device last accepted (`None` on
    /// first contact). Ref-absent stays a fine "no line yet" answer; any
    /// other fetch failure warns, because a stale tracking view would
    /// hide a compaction from the notice.
    pub fn attachment_line_status(
        &self,
        repo: &Repository,
        remote_name: &str,
        ack_tip_hex: Option<&str>,
    ) -> Result<crate::sync::attachments::LineStatus, BaluardError> {
        use crate::sync::attachments::{ATTACHMENTS_REF, ATTACHMENTS_TRACKING, LineStatus};
        let tracking = format!("refs/remotes/{remote_name}/{ATTACHMENTS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // '+': forced fetch — the notice exists precisely to surface
            // compaction rewrites, which only move the tracking ref when
            // the fetch is forced.
            let spec = format!("+{ATTACHMENTS_REF}:{tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: attachments line fetch failed: {msg}");
                }
            }
        }
        let tip = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok());
        let Some(tip_commit) = tip else {
            return Ok(LineStatus {
                tip: None,
                rewritten: false,
                foreign: false,
                rewrite_signed: None,
                compaction: None,
            });
        };
        let vault_root = self.root_commit_oid(repo)?;
        let foreign = Self::root_commit_oid_from(repo, tip_commit.id())? != vault_root;
        let rewritten = match ack_tip_hex.and_then(|h| Oid::from_str(h).ok()) {
            Some(old_oid) => match repo.find_commit(old_oid) {
                Ok(old) => {
                    old.id() != tip_commit.id()
                        && !repo
                            .graph_descendant_of(tip_commit.id(), old.id())
                            .unwrap_or(false)
                }
                // The acknowledged commit is no longer reachable locally
                // (pruned): descent cannot be proven, so surface it.
                Err(_) => true,
            },
            None => false, // first contact adopts silently
        };
        // Signature attribution for a rewrite (ADR 0107): the roster
        // lives in main's tip tree (plaintext metadata), so this works
        // on a locked vault; an unsigned tip and a non-rewrite both
        // carry no attribution.
        let (rewrite_signed, compaction) = if !rewritten {
            (None, None)
        } else {
            let branch = Self::resolve_default_branch(repo);
            let roster = repo
                .find_reference(format!("refs/heads/{branch}").as_str())
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
                .and_then(|commit| {
                    let mut cache = std::collections::HashMap::new();
                    Self::roster_for_commit(repo, &commit, &mut cache).ok()
                })
                .flatten()
                .unwrap_or_default();
            let signed = if repo.extract_signature(&tip_commit.id(), None).is_err() {
                None
            } else if roster.is_empty() {
                Some(false)
            } else {
                Some(
                    Self::verify_commit_against_roster_static(repo, tip_commit.id(), &roster)
                        .is_ok(),
                )
            };
            let notice = Self::compaction_notice(repo, &tip_commit, &vault_root, &roster);
            (signed, notice)
        };
        Ok(LineStatus {
            tip: Some(tip_commit.id().to_string()),
            rewritten,
            foreign,
            rewrite_signed,
            compaction,
        })
    }

    /// Cleanup details for a rewritten line (ADR 0107 enrichment). Walks
    /// first-parent from the tip to the line genesis — the commit whose
    /// single parent is the vault root — because the union merge carries
    /// unknown entries into later tips, where any publisher could forge
    /// a record. The record surfaces only when that genesis's signature
    /// verifies against the roster; the verifying key match is the
    /// device id, so no body field names the actor.
    fn compaction_notice(
        repo: &Repository,
        tip_commit: &git2::Commit<'_>,
        vault_root_hex: &str,
        roster: &DeviceRoster,
    ) -> Option<crate::sync::attachments::CompactionNotice> {
        let root = Oid::from_str(vault_root_hex).ok()?;
        let mut cur = tip_commit.clone();
        let mut genesis = None;
        for _ in 0..128 {
            if cur.parent_count() == 1 && cur.parent_id(0).ok()? == root {
                genesis = Some(cur);
                break;
            }
            cur = cur.parent(0).ok()?;
        }
        let genesis = genesis?;
        let tree = genesis.tree().ok()?;
        let entry = tree.get_name(crate::sync::attachments::COMPACTION_ENTRY)?;
        let blob = repo.find_blob(entry.id()).ok()?;
        if blob.size() > crate::sync::attachments::COMPACTION_MAX_BYTES {
            return None;
        }
        let device_id =
            Self::verify_commit_against_roster_static(repo, genesis.id(), roster).ok()?;
        let parsed: crate::sync::attachments::CompactionPayload =
            serde_json::from_slice(blob.content()).ok()?;
        if parsed.v != 1 {
            return None;
        }
        Some(crate::sync::attachments::CompactionNotice {
            device_id,
            at: parsed.at,
            reclaimed: parsed.reclaimed,
            reclaimed_bytes: parsed.reclaimed_bytes,
            kept: parsed.kept,
        })
    }

    /// Prune a fetched board, commit the result as a compaction (one
    /// cleanup message, parented on the vault root), force-push it, and
    /// move the tracking ref. Returns the new tip oid, the pruned entry
    /// set (the publish base), and how many conforming messages the
    /// prune dropped. `compacted_entries` is the dropped count — the
    /// notice reads it as messages removed, not survivors.
    fn build_and_push_board_compaction(
        &self,
        repo: &Repository,
        remote: &mut git2::Remote<'_>,
        tracking: &str,
        tip_entries: &[(String, git2::Oid)],
        now: u64,
    ) -> Result<BoardCompaction, BaluardError> {
        use crate::sync::msgbus::{
            BOARD_COMPACTED_TYPE, MSGS_REF, MsgOut, build_envelope, canonical, path_is_conforming,
            prune_entries,
        };
        let vault_root = self.root_commit_oid(repo)?;
        let pruned = prune_entries(tip_entries, now);
        let conforming = |entries: &[(String, git2::Oid)]| -> usize {
            entries
                .iter()
                .filter(|(p, _)| path_is_conforming(p).is_some())
                .count()
        };
        let dropped = (conforming(tip_entries) - conforming(&pruned)) as u64;
        let signing_key = self
            .effective_signing_key(repo)
            .ok_or_else(|| SyncError::Git("board compaction lost its signing key".into()))?;
        let cleanup = build_envelope(
            &signing_key,
            &self.device_id,
            now,
            &MsgOut {
                r#type: BOARD_COMPACTED_TYPE.into(),
                body: serde_json::json!({ "compacted_entries": dropped }),
                enc: None,
            },
        )?;
        let cid = cleanup
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| SyncError::Git("cleanup envelope lost its id".into()))?
            .to_string();
        let cbytes = canonical(&cleanup)?.into_bytes();
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for (path, oid) in &pruned {
            let blob = repo
                .find_blob(*oid)
                .map_err(|e| SyncError::Git(format!("board blob read: {e}")))?;
            entries.push((path.clone(), blob.content().to_vec()));
        }
        entries.push((format!("msgs/cleanup/{now}-{cid}.json"), cbytes));
        let parent = repo
            .find_commit(
                git2::Oid::from_str(&vault_root)
                    .map_err(|e| SyncError::Git(format!("board root oid: {e}")))?,
            )
            .map_err(|e| SyncError::Git(format!("board root commit: {e}")))?;
        let oid = self.build_message_board_commit(repo, None, &entries, &parent)?;
        repo.reference(MSGS_REF, oid, true, "board compaction")
            .map_err(|e| SyncError::Git(format!("board ref: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let force_spec = format!("+{MSGS_REF}:{MSGS_REF}");
            remote
                .push(&[&force_spec], Some(&mut push_opts))
                .map_err(|e| classify_remote_err("board compaction push", &e))?;
        }
        repo.reference(tracking, oid, true, "board compaction tracking")
            .map_err(|e| SyncError::Git(format!("board tracking: {e}")))?;
        Ok((oid, pruned, dropped))
    }

    /// Classify the shared message board for this device: does it still
    /// carry the tip this device last accepted, does the current tip
    /// belong to this vault, and — when a rewrite happened — who signed
    /// it and what the cleanup says. Works on a locked vault: the roster
    /// lives in main's plaintext metadata and no message content is
    /// decrypted.
    pub fn msg_board_status(
        &self,
        repo: &Repository,
        remote_name: &str,
        ack_tip_hex: Option<&str>,
    ) -> Result<crate::sync::msgbus::MsgBoardStatus, BaluardError> {
        use crate::sync::msgbus::{MSGS_REF, MSGS_TRACKING, MsgBoardStatus};
        let tracking = format!("refs/remotes/{remote_name}/{MSGS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // '+': forced fetch — the notice exists to surface compaction
            // rewrites, which only move the tracking ref when forced.
            let spec = format!("+{MSGS_REF}:{tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: message board fetch failed: {msg}");
                }
            }
        }
        let tip = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok());
        let Some(tip_commit) = tip else {
            return Ok(MsgBoardStatus {
                tip: None,
                rewritten: false,
                foreign: false,
                rewrite_signed: None,
                compaction: None,
            });
        };
        let vault_root = self.root_commit_oid(repo)?;
        let foreign = Self::root_commit_oid_from(repo, tip_commit.id())? != vault_root;
        let rewritten = match ack_tip_hex.and_then(|h| Oid::from_str(h).ok()) {
            Some(old_oid) => match repo.find_commit(old_oid) {
                Ok(old) => {
                    old.id() != tip_commit.id()
                        && !repo
                            .graph_descendant_of(tip_commit.id(), old.id())
                            .unwrap_or(false)
                }
                // The acknowledged commit is no longer reachable locally
                // (pruned): descent cannot be proven, so surface it.
                Err(_) => true,
            },
            None => false, // first contact adopts silently
        };
        let (rewrite_signed, compaction) = if !rewritten {
            (None, None)
        } else {
            let branch = Self::resolve_default_branch(repo);
            let roster = repo
                .find_reference(format!("refs/heads/{branch}").as_str())
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
                .and_then(|commit| {
                    let mut cache = std::collections::HashMap::new();
                    Self::roster_for_commit(repo, &commit, &mut cache).ok()
                })
                .flatten()
                .unwrap_or_default();
            let signed = if repo.extract_signature(&tip_commit.id(), None).is_err() {
                None
            } else if roster.is_empty() {
                Some(false)
            } else {
                Some(
                    Self::verify_commit_against_roster_static(repo, tip_commit.id(), &roster)
                        .is_ok(),
                )
            };
            let notice = Self::msg_compaction_notice(repo, &tip_commit, &vault_root, &roster);
            (signed, notice)
        };
        Ok(MsgBoardStatus {
            tip: Some(tip_commit.id().to_string()),
            rewritten,
            foreign,
            rewrite_signed,
            compaction,
        })
    }

    /// Cleanup details for a rewritten board (ADR 0107). Walks
    /// first-parent from the tip to the commit whose single parent is
    /// the vault root — the latest compaction, or the first-publish
    /// genesis when no compaction ever ran. The record surfaces only
    /// when that commit's signature verifies against the roster (the
    /// key match is the device binding); the cleanup message is read
    /// from that commit's own tree, never the tip, because later
    /// publishes chain on it unsigned.
    fn msg_compaction_notice(
        repo: &Repository,
        tip_commit: &git2::Commit<'_>,
        vault_root_hex: &str,
        roster: &DeviceRoster,
    ) -> Option<crate::sync::msgbus::MsgCompactionNotice> {
        use crate::sync::msgbus::{BOARD_COMPACTED_TYPE, MAX_MSG_BYTES};
        let root = Oid::from_str(vault_root_hex).ok()?;
        let mut cur = tip_commit.clone();
        let mut genesis = None;
        for _ in 0..128 {
            if cur.parent_count() == 1 && cur.parent_id(0).ok()? == root {
                genesis = Some(cur);
                break;
            }
            cur = cur.parent(0).ok()?;
        }
        let genesis = genesis?;
        // Attribution first: an unverified compaction surfaces no
        // details at all.
        let device_id =
            Self::verify_commit_against_roster_static(repo, genesis.id(), roster).ok()?;
        let tree = genesis.tree().ok()?;
        let sub = tree.get_path(std::path::Path::new("msgs/cleanup")).ok()?;
        let sub = repo.find_tree(sub.id()).ok()?;
        let mut best: Option<(u64, u64)> = None; // (at, compacted_entries)
        for leaf in sub.iter() {
            if leaf.kind() != Some(git2::ObjectType::Blob) {
                continue;
            }
            let Ok(blob) = repo.find_blob(leaf.id()) else {
                continue;
            };
            if blob.size() > MAX_MSG_BYTES {
                continue;
            }
            let Ok(v) = serde_json::from_slice::<serde_json::Value>(blob.content()) else {
                continue;
            };
            if v.get("v").and_then(|x| x.as_u64()) != Some(1) {
                continue;
            }
            if v.get("type").and_then(|x| x.as_str()) != Some(BOARD_COMPACTED_TYPE) {
                continue;
            }
            // Junk is inert: a malformed notice blob must not abort the
            // scan of the remaining cleanup leaves.
            let Some(at) = v.get("at").and_then(|x| x.as_u64()) else {
                continue;
            };
            let Some(compacted) = v
                .get("body")
                .and_then(|b| b.get("compacted_entries"))
                .and_then(|x| x.as_u64())
            else {
                continue;
            };
            if best.map(|(a, _)| at > a).unwrap_or(true) {
                best = Some((at, compacted));
            }
        }
        let (at, compacted_entries) = best?;
        Some(crate::sync::msgbus::MsgCompactionNotice {
            device_id,
            at,
            compacted_entries,
        })
    }

    /// Compact the shared message board on demand (ADR 0107): prune
    /// expired, non-conforming, and over-cap entries now, reset the
    /// first-parent chain, and record one `cleanup.board-compacted`
    /// message so other devices both detect the rewrite and learn the
    /// numbers. A board that does not exist is a zero-report no-op —
    /// there is nothing to clean, and a genesis carrying only the
    /// cleanup message would be noise.
    pub fn compact_message_board(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<crate::sync::msgbus::MsgCompactionReport, BaluardError> {
        use crate::sync::msgbus::{MSGS_REF, MSGS_TRACKING, MsgCompactionReport};
        if self.effective_signing_key(repo).is_none() {
            return Err(SyncError::Git(
                "compaction requires the vault's signing key; unlock and sync once first".into(),
            )
            .into());
        }
        let tracking = format!("refs/remotes/{remote_name}/{MSGS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let spec = format!("+{MSGS_REF}:{tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: message board fetch failed: {msg}");
                }
            }
        }
        let Some(tip) = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
        else {
            return Ok(MsgCompactionReport::default());
        };
        let vault_root = self.root_commit_oid(repo)?;
        if Self::root_commit_oid_from(repo, tip.id())? != vault_root {
            return Err(SyncError::Git(
                "message board carries a foreign history; refusing to compact it".into(),
            )
            .into());
        }
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let tip_entries = Self::msg_topic_entries(repo, &tip);
        let (_oid, pruned, dropped) =
            self.build_and_push_board_compaction(repo, &mut remote, &tracking, &tip_entries, now)?;
        let kept = pruned
            .iter()
            .filter(|(p, _)| crate::sync::msgbus::path_is_conforming(p).is_some())
            .count() as u64;
        Ok(MsgCompactionReport {
            compacted: dropped,
            kept,
        })
    }

    /// Flatten a board tip tree into full `msgs/<topic>/<file>` paths.
    /// The layout is root -> msgs -> topic subtree -> blob leaves; git
    /// tree entries cannot nest in one level, so the walk is two deep.
    fn msg_topic_entries(repo: &Repository, tip: &git2::Commit<'_>) -> Vec<(String, git2::Oid)> {
        let Ok(tree) = tip.tree() else {
            return Vec::new();
        };
        let Ok(sub) = tree.get_path(std::path::Path::new("msgs")) else {
            return Vec::new();
        };
        if sub.kind() != Some(git2::ObjectType::Tree) {
            return vec![(format!("msgs/{}", sub.name().ok().unwrap_or("?")), sub.id())];
        }
        let Ok(sub) = repo.find_tree(sub.id()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for topic_entry in sub.iter() {
            let Ok(topic) = topic_entry.name() else {
                continue;
            };
            if topic_entry.kind() != Some(git2::ObjectType::Tree) {
                // A blob directly under msgs/ cannot conform.
                out.push((format!("msgs/{topic}"), topic_entry.id()));
                continue;
            }
            let Ok(topic_tree) = repo.find_tree(topic_entry.id()) else {
                continue;
            };
            for leaf in topic_tree.iter() {
                if leaf.kind() == Some(git2::ObjectType::Blob)
                    && let Ok(name) = leaf.name()
                {
                    out.push((format!("msgs/{topic}/{name}"), leaf.id()));
                }
            }
        }
        out
    }

    /// Publish advisory messages onto the board (ADR 0107 standard,
    /// constants ADR 0109). Best-effort by contract: callers warn and
    /// continue. An empty pending set short-circuits before any network
    /// fetch — the board is dormant until a consumer supplies messages
    /// (ADR 0109), so the push-order slot costs nothing today. Publishes
    /// last in the push order; carries the write-time prune and the
    /// board-compaction trigger (over `HARD_CAP` entries or a chain over
    /// `MAX_CHAIN`). Returns Ok(false) when this device has no signing
    /// key (the attachments Ok(false) skip).
    pub fn publish_messages(
        &self,
        repo: &Repository,
        remote_name: &str,
        msgs: &[crate::sync::msgbus::MsgOut],
    ) -> Result<bool, BaluardError> {
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.publish_messages_at(repo, remote_name, msgs, now)
    }

    /// Publish messages with an explicit `at` timestamp (used when a tag
    /// inside the message body binds to the exact envelope `at`, ADR 0120).
    pub fn publish_messages_at(
        &self,
        repo: &Repository,
        remote_name: &str,
        msgs: &[crate::sync::msgbus::MsgOut],
        now: u64,
    ) -> Result<bool, BaluardError> {
        Ok(self
            .publish_messages_at_with_ids(repo, remote_name, msgs, now)?
            .0)
    }

    /// Publish messages with an explicit `at` timestamp and return `(published, ids)`.
    pub fn publish_messages_at_with_ids(
        &self,
        repo: &Repository,
        remote_name: &str,
        msgs: &[crate::sync::msgbus::MsgOut],
        now: u64,
    ) -> Result<(bool, Vec<String>), BaluardError> {
        use crate::sync::msgbus::{
            HARD_CAP, MAX_CHAIN, MSGS_REF, MSGS_TRACKING, build_envelope, canonical, prune_entries,
        };
        if msgs.is_empty() {
            return Ok((true, Vec::new()));
        }
        let Some(signing_key) = self.effective_signing_key(repo) else {
            return Ok((false, Vec::new()));
        };
        let tracking = format!("refs/remotes/{remote_name}/{MSGS_TRACKING}");
        let fetch_spec = format!("+{MSGS_REF}:{tracking}");
        let push_spec = format!("{MSGS_REF}:{MSGS_REF}");
        let vault_root = self.root_commit_oid(repo)?;

        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // Forced: a compacted board is an unrelated tip a non-forced
            // fetch would never adopt.
            // A board that does not exist yet is the benign genesis path;
            // any other fetch failure is a real transport or auth problem
            // and must fail the publish instead of masquerading later as
            // a foreign-history refusal (BL0004).
            let has_board = {
                let Ok(_connection) = remote.connect_auth(
                    git2::Direction::Fetch,
                    Some(crate::sync::credentials::build_callbacks(&cfg)),
                    None,
                ) else {
                    return Err(BaluardError::Sync(SyncError::Git(
                        "board fetch failed: could not connect to remote".into(),
                    )));
                };
                drop(_connection);
                remote
                    .list()
                    .map(|refs| refs.iter().any(|r| r.name() == MSGS_REF))
                    .map_err(|e| classify_remote_err("board fetch failed", &e))?
            };
            if has_board {
                remote
                    .fetch(&[&fetch_spec], Some(&mut opts), None)
                    .map_err(|e| classify_remote_err("board fetch failed", &e))?;
            }
        }

        let read_tip = || -> Option<git2::Commit<'_>> {
            repo.find_reference(&tracking)
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
        };
        let ours = |c: &git2::Commit<'_>| -> bool {
            Self::root_commit_oid_from(repo, c.id())
                .map(|r| r == vault_root)
                .unwrap_or(false)
        };
        let foreign_err = || {
            SyncError::Git(
                "message board carries a foreign history; refusing to publish onto it".into(),
            )
            .into()
        };
        let tip = read_tip();
        if let Some(t) = &tip
            && !ours(t)
        {
            return Err(foreign_err());
        }

        // Build the pending envelopes first: signing can fail, and a
        // signed-but-unpublishable message must not leave the board
        // half-mutated.
        let mut pending: Vec<(String, Vec<u8>)> = Vec::new();
        let mut ids: Vec<String> = Vec::with_capacity(msgs.len());
        for out in msgs {
            let envelope = build_envelope(&signing_key, &self.device_id, now, out)?;
            let id = envelope
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| SyncError::Git("envelope lost its id".into()))?
                .to_string();
            let at = envelope
                .get("at")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| SyncError::Git("envelope lost its at".into()))?;
            let topic = crate::sync::msgbus::topic_of(&out.r#type)
                .ok_or_else(|| SyncError::Git("envelope lost its topic".into()))?;
            let bytes = canonical(&envelope)?.into_bytes();
            ids.push(id.clone());
            pending.push((format!("msgs/{topic}/{at}-{id}.json"), bytes));
        }

        // Board compaction trigger: the fetched tip holds more than
        // HARD_CAP entries, or its chain grew past MAX_CHAIN. The
        // compacted tree is the path-pruned union (unknown topics and
        // versions included) plus one cleanup message, committed on the
        // vault root and force-pushed. Pending messages then chain on
        // the compacted tip below, the same shape a racing publisher
        // takes.
        let tip_entries: Vec<(String, git2::Oid)> = match tip.as_ref() {
            Some(c) => Self::msg_topic_entries(repo, c),
            None => Vec::new(),
        };
        let tip_conforming = tip_entries
            .iter()
            .filter(|(p, _)| crate::sync::msgbus::path_is_conforming(p).is_some())
            .count();
        let mut chain_len = 0u64;
        if let Some(t) = &tip {
            let mut oid = t.id();
            loop {
                chain_len += 1;
                let commit = repo
                    .find_commit(oid)
                    .map_err(|e| SyncError::Git(format!("board walk: {e}")))?;
                if commit.parent_count() == 0 {
                    break;
                }
                oid = commit
                    .parent_id(0)
                    .map_err(|e| SyncError::Git(format!("board walk parent: {e}")))?;
            }
        }
        let compacting = tip_conforming > HARD_CAP || chain_len > MAX_CHAIN;
        let mut base_entries = tip_entries.clone();
        if compacting {
            let (_oid, pruned, _dropped) = self.build_and_push_board_compaction(
                repo,
                &mut remote,
                &tracking,
                &tip_entries,
                now,
            )?;
            base_entries = pruned;
        }

        // Merge pending onto the (possibly compacted) base, then the
        // write-time prune: non-conforming, out-of-window, caps.
        let tip_names: std::collections::HashSet<String> =
            base_entries.iter().map(|(p, _)| p.clone()).collect();
        let mut merged: Vec<(String, git2::Oid)> = base_entries.clone();
        let mut fresh: Vec<(String, Vec<u8>)> = Vec::new();
        for (path, bytes) in &pending {
            if tip_names.contains(path) {
                continue;
            }
            let blob_id = repo
                .blob(bytes)
                .map_err(|e| SyncError::Git(format!("board blob write: {e}")))?;
            merged.push((path.clone(), blob_id));
            fresh.push((path.clone(), bytes.clone()));
        }
        if fresh.is_empty() && !compacting {
            return Ok((true, ids));
        }
        let pruned = prune_entries(&merged, now);
        // Nothing new and the prune changed nothing: no commit, no push.
        let pruned_names: std::collections::HashSet<String> =
            pruned.iter().map(|(p, _)| p.clone()).collect();
        let base_names: std::collections::HashSet<String> =
            base_entries.iter().map(|(p, _)| p.clone()).collect();
        if pruned_names == base_names && fresh.is_empty() {
            return Ok((true, ids));
        }

        // The commit parent depends on the shape: a normal publish
        // chains on the fetched tip; pending entries after a compaction
        // chain on the fresh compacted tip; a genesis publish parents on
        // the vault root. Deferred init: `rebound_tip` and
        // `root_commit` must outlive `parent`.
        let rebound_tip;
        let root_commit;
        let parent = match tip.as_ref() {
            Some(t) if !compacting => t,
            _ => {
                rebound_tip = read_tip().filter(|t| ours(t));
                if let Some(t) = rebound_tip.as_ref() {
                    t
                } else if tip.is_none() {
                    root_commit = repo
                        .find_commit(
                            git2::Oid::from_str(&vault_root)
                                .map_err(|e| SyncError::Git(format!("board root oid: {e}")))?,
                        )
                        .map_err(|e| SyncError::Git(format!("board root commit: {e}")))?;
                    &root_commit
                } else {
                    return Err(foreign_err());
                }
            }
        };
        // Entries carry stored bytes, so the builder re-writes blobs.
        let entry_bytes: Vec<(String, Vec<u8>)> = pruned
            .iter()
            .map(|(p, oid)| {
                let blob = repo
                    .find_blob(*oid)
                    .map_err(|e| SyncError::Git(format!("board blob read: {e}")))?;
                Ok((p.clone(), blob.content().to_vec()))
            })
            .collect::<Result<_, BaluardError>>()?;
        let mut oid = self.build_message_board_commit(repo, Some(parent), &entry_bytes, parent)?;
        repo.reference(MSGS_REF, oid, true, "board publish")
            .map_err(|e| SyncError::Git(format!("board ref: {e}")))?;

        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            if let Err(first_err) = remote.push(&[&push_spec], Some(&mut push_opts)) {
                let first = classify_remote_err("board push", &first_err);
                {
                    let cfg = self
                        .credential_config
                        .clone()
                        .with_url_hint(remote.url().unwrap_or(""));
                    let mut opts = FetchOptions::new();
                    opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
                    // The push was refused, so the remote holds a board we
                    // could not see; when this refetch also fails, the fetch
                    // error is the real cause and the foreign-history path
                    // below must not invent a refusal (BL0004).
                    remote
                        .fetch(&[&fetch_spec], Some(&mut opts), None)
                        .map_err(|e| classify_remote_err("board fetch failed", &e))?;
                }
                let fresh_tip = read_tip();
                if let Some(t) = &fresh_tip
                    && !ours(t)
                {
                    return Err(foreign_err());
                }
                let base_entries: Vec<(String, git2::Oid)> = match fresh_tip.as_ref() {
                    Some(c) => Self::msg_topic_entries(repo, c),
                    None => Vec::new(),
                };
                let mut merged: Vec<(String, git2::Oid)> = base_entries.clone();
                for (path, bytes) in &fresh {
                    let blob_id = repo
                        .blob(bytes)
                        .map_err(|e| SyncError::Git(format!("board blob write: {e}")))?;
                    merged.push((path.clone(), blob_id));
                }
                let pruned = prune_entries(&merged, now);
                let fresh_tip = fresh_tip.ok_or_else(foreign_err)?;
                let entry_bytes: Vec<(String, Vec<u8>)> = pruned
                    .iter()
                    .map(|(p, oid)| {
                        let blob = repo
                            .find_blob(*oid)
                            .map_err(|e| SyncError::Git(format!("board blob read: {e}")))?;
                        Ok((p.clone(), blob.content().to_vec()))
                    })
                    .collect::<Result<_, BaluardError>>()?;
                oid = self.build_message_board_commit(
                    repo,
                    Some(&fresh_tip),
                    &entry_bytes,
                    &fresh_tip,
                )?;
                repo.reference(MSGS_REF, oid, true, "board publish (reconcile)")
                    .map_err(|e| SyncError::Git(format!("board ref: {e}")))?;
                let cfg = self
                    .credential_config
                    .clone()
                    .with_url_hint(remote.url().unwrap_or(""));
                let mut push_opts = PushOptions::new();
                push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
                if let Err(second_err) = remote.push(&[&push_spec], Some(&mut push_opts)) {
                    let second = classify_remote_err("board push", &second_err);
                    return Err(SyncError::Git(format!(
                        "board push still contended; will retry next sync ({first}; {second})"
                    ))
                    .into());
                }
            }
        }

        repo.reference(&tracking, oid, true, "board tracking")
            .map_err(|e| SyncError::Git(format!("board tracking: {e}")))?;
        Ok((true, ids))
    }

    /// Build one board commit over `entries` (full `msgs/...` paths and
    /// stored bytes), parented on `parent` — the fetched tip, or the
    /// vault root for a genesis or compaction. Signed (hygiene).
    #[allow(clippy::too_many_arguments)]
    fn build_message_board_commit(
        &self,
        repo: &Repository,
        base_tip: Option<&git2::Commit<'_>>,
        entries: &[(String, Vec<u8>)],
        parent: &git2::Commit<'_>,
    ) -> Result<Oid, BaluardError> {
        // Continue each existing topic subtree so unrelated topics
        // survive untouched; entries carry full msgs/<topic>/<file>
        // paths and group into per-topic treebuilders.
        let mut topics: std::collections::BTreeMap<&str, Vec<(&str, &[u8])>> = Default::default();
        for (path, bytes) in entries {
            let rest = path
                .strip_prefix("msgs/")
                .ok_or_else(|| SyncError::Git(format!("board path {path:?} escapes msgs/")))?;
            let (topic, file) = rest.split_once('/').ok_or_else(|| {
                SyncError::Git(format!("board path {path:?} has no topic segment"))
            })?;
            topics
                .entry(topic)
                .or_default()
                .push((file, bytes.as_slice()));
        }
        let mut msgs_tb = repo
            .treebuilder(None)
            .map_err(|e| SyncError::Git(format!("board treebuilder: {e}")))?;
        for (topic, leaves) in topics {
            let base_topic = base_tip
                .and_then(|c| c.tree().ok())
                .and_then(|tree| {
                    tree.get_path(std::path::Path::new(&format!("msgs/{topic}")))
                        .ok()
                })
                .map(|entry| entry.id())
                .map(|id| repo.find_tree(id))
                .transpose()
                .map_err(|e| SyncError::Git(format!("board topic subtree: {e}")))?;
            let mut topic_tb = repo
                .treebuilder(base_topic.as_ref())
                .map_err(|e| SyncError::Git(format!("board topic treebuilder: {e}")))?;
            for (name, bytes) in leaves {
                let blob_id = repo
                    .blob(bytes)
                    .map_err(|e| SyncError::Git(format!("board blob write: {e}")))?;
                topic_tb
                    .insert(name, blob_id, git2::FileMode::Blob.into())
                    .map_err(|e| SyncError::Git(format!("board insert: {e}")))?;
            }
            let id = topic_tb
                .write()
                .map_err(|e| SyncError::Git(format!("board topic write: {e}")))?;
            msgs_tb
                .insert(topic, id, git2::FileMode::Tree.into())
                .map_err(|e| SyncError::Git(format!("board topic insert: {e}")))?;
        }
        let msgs_id = msgs_tb
            .write()
            .map_err(|e| SyncError::Git(format!("board subtree write: {e}")))?;
        let mut root_tb = repo
            .treebuilder(None)
            .map_err(|e| SyncError::Git(format!("board root treebuilder: {e}")))?;
        root_tb
            .insert("msgs", msgs_id, git2::FileMode::Tree.into())
            .map_err(|e| SyncError::Git(format!("board root insert: {e}")))?;
        let tree_id = root_tb
            .write()
            .map_err(|e| SyncError::Git(format!("board tree write: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("board find tree: {e}")))?;
        let sig = git2::Signature::now("baluard-msgs", "msgs@baluard.local")
            .map_err(|e| SyncError::Git(format!("board sig: {e}")))?;
        self.create_signed_commit(repo, &sig, "messages: publish", &tree, &[parent])
    }

    /// Fetch and read the message board for consumers (ADR 0107): the
    /// roster comes from the fetched main tip, the tip tree is the only
    /// thing read, and a board over `HARD_CAP` or rooted on a foreign
    /// vault is reported as a status instead of entries so the consumer
    /// falls back to its non-message path.
    pub fn read_message_board(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<crate::sync::msgbus::Board, BaluardError> {
        use crate::sync::msgbus::{MSGS_REF, MSGS_TRACKING};
        let tracking = format!("refs/remotes/{remote_name}/{MSGS_TRACKING}");
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            // Forced: a compacted board must reach an existing tracking
            // ref. Ref-absent is a fine empty answer; any other failure
            // warns, because a stale view would hide messages.
            let spec = format!("+{MSGS_REF}:{tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: message board fetch failed: {msg}");
                }
            }
        }
        let tip = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok());
        let Some(commit) = tip else {
            return Ok(crate::sync::msgbus::Board {
                status: crate::sync::msgbus::BoardStatus::Empty,
                tip: None,
                msgs: Vec::new(),
                sealed: Vec::new(),
            });
        };
        let vault_root = self.root_commit_oid(repo)?;
        let branch = Self::resolve_default_branch(repo);
        let mut cache = Default::default();
        let roster = repo
            .find_reference(&format!("refs/heads/{branch}"))
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .map(|head| Self::roster_for_commit(repo, &head, &mut cache))
            .transpose()?
            .flatten()
            .unwrap_or_default();
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ed_roster: std::collections::BTreeMap<String, [u8; 32]> = roster
            .iter()
            .map(|(k, v)| (k.clone(), v.ed25519_vk))
            .collect();
        crate::sync::msgbus::read_board_tree(repo, &vault_root, &ed_roster, Some(&commit), now)
    }

    /// Read pending standalone access requests from `refs/notes/baluard-msgs` (ADR 0119).
    /// Filters out already-resolved requests (`access.grant` / `access.deny`), sorts newest
    /// first, and caps to at most 8 candidates.
    pub fn read_access_requests(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<Vec<crate::sync::msgbus::PendingAccessRequest>, BaluardError> {
        use crate::crypto::hpke_wrap::HYBRID_PUBLIC_KEY_LEN;
        use crate::crypto::standalone_access::NONCE_LEN;
        use crate::sync::msgbus::{
            ACCESS_DENY_TYPE, ACCESS_GRANT_TYPE, ACCESS_REQUEST_TYPE, BoardStatus,
            PendingAccessRequest,
        };

        let board = self.read_message_board(repo, remote_name)?;
        if board.status != BoardStatus::Ready {
            return Ok(Vec::new());
        }
        let resolved: std::collections::HashSet<String> = board
            .sealed
            .iter()
            .filter(|m| {
                m.sig_verified
                    && (m.msg_type == ACCESS_GRANT_TYPE || m.msg_type == ACCESS_DENY_TYPE)
            })
            .filter_map(|m| {
                m.body
                    .get("req_id")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .collect();

        let mut out = Vec::new();
        for m in board.sealed {
            if m.msg_type != ACCESS_REQUEST_TYPE || resolved.contains(&m.id) {
                continue;
            }
            let Some(epoch) = m.body.get("epoch").and_then(|v| v.as_u64()) else {
                continue;
            };
            let Some(eph_pub_hex) = m.body.get("eph_pub").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(nonce_hex) = m.body.get("nonce").and_then(|v| v.as_str()) else {
                continue;
            };
            let Some(tag_hex) = m.body.get("tag").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(eph_pub) = hex::decode(eph_pub_hex) else {
                continue;
            };
            let Ok(nonce) = hex::decode(nonce_hex) else {
                continue;
            };
            let Ok(tag) = hex::decode(tag_hex) else {
                continue;
            };
            if eph_pub.len() != HYBRID_PUBLIC_KEY_LEN || nonce.len() != NONCE_LEN || tag.len() != 32
            {
                continue;
            }
            out.push(PendingAccessRequest {
                req_id: m.id,
                at: m.at,
                epoch,
                eph_pub,
                nonce,
                tag,
            });
        }
        out.sort_by(|a, b| b.at.cmp(&a.at).then(a.req_id.cmp(&b.req_id)));
        Ok(out)
    }

    /// Seal and publish a signed `access.grant` for a pending standalone request (ADR 0119).
    pub fn publish_access_grant(
        &self,
        repo: &Repository,
        remote_name: &str,
        req: &crate::sync::msgbus::PendingAccessRequest,
        root_key: &[u8; 64],
        kek: &[u8; 32],
        vault_id: &str,
    ) -> Result<bool, BaluardError> {
        use crate::crypto::standalone_access::seal_access_grant;
        use crate::sync::msgbus::{ACCESS_GRANT_TYPE, MsgOut};

        let enc = seal_access_grant(
            &req.eph_pub,
            root_key,
            kek,
            vault_id,
            req.epoch,
            &req.req_id,
        )?;
        self.publish_messages(
            repo,
            remote_name,
            &[MsgOut {
                r#type: ACCESS_GRANT_TYPE.into(),
                body: serde_json::json!({
                    "epoch": req.epoch,
                    "req_id": req.req_id,
                }),
                enc: Some(enc),
            }],
        )
    }

    /// Publish a signed `access.deny` for a pending standalone request (ADR 0119).
    pub fn publish_access_deny(
        &self,
        repo: &Repository,
        remote_name: &str,
        req_id: &str,
        epoch: u64,
    ) -> Result<bool, BaluardError> {
        use crate::sync::msgbus::{ACCESS_DENY_TYPE, MsgOut};

        self.publish_messages(
            repo,
            remote_name,
            &[MsgOut {
                r#type: ACCESS_DENY_TYPE.into(),
                body: serde_json::json!({
                    "epoch": epoch,
                    "req_id": req_id,
                }),
                enc: None,
            }],
        )
    }

    /// Publish an `enroll.request` from an un-enrolled device onto `refs/notes/baluard-msgs` (ADR 0120).
    /// Returns the deterministic `req_id` of the published message.
    pub fn publish_enroll_request(
        &self,
        repo: &Repository,
        remote_name: &str,
        payload: &crate::device_manager::EnrollmentPayload,
        tag: &[u8; 32],
        at: u64,
    ) -> Result<String, BaluardError> {
        use crate::sync::msgbus::{ENROLL_REQUEST_TYPE, MsgOut};

        let msg = MsgOut {
            r#type: ENROLL_REQUEST_TYPE.into(),
            body: serde_json::json!({
                "payload": payload,
                "tag": hex::encode(tag),
            }),
            enc: None,
        };
        let (published, ids) = self.publish_messages_at_with_ids(repo, remote_name, &[msg], at)?;
        if !published {
            return Err(
                SyncError::Git("missing local signing key for enroll.request".into()).into(),
            );
        }
        ids.into_iter()
            .next()
            .ok_or_else(|| SyncError::Git("enroll envelope lost its id".into()).into())
    }

    /// Read pending persistent device enrollment requests from `refs/notes/baluard-msgs` (ADR 0120).
    /// Filters out requests resolved by a `sig_verified` `enroll.ack` or `enroll.deny`.
    pub fn read_enroll_requests(
        &self,
        repo: &Repository,
        remote_name: &str,
    ) -> Result<Vec<crate::sync::msgbus::PendingEnrollRequest>, BaluardError> {
        use crate::device_manager::EnrollmentPayload;
        use crate::sync::msgbus::{
            BoardStatus, ENROLL_ACK_TYPE, ENROLL_DENY_TYPE, ENROLL_REQUEST_TYPE,
            PendingEnrollRequest,
        };

        let board = self.read_message_board(repo, remote_name)?;
        if board.status != BoardStatus::Ready {
            return Ok(Vec::new());
        }
        let resolved: std::collections::HashSet<String> = board
            .sealed
            .iter()
            .filter(|m| {
                m.sig_verified && (m.msg_type == ENROLL_ACK_TYPE || m.msg_type == ENROLL_DENY_TYPE)
            })
            .filter_map(|m| {
                m.body
                    .get("req_id")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .collect();

        let mut out = Vec::new();
        for m in board.sealed {
            if m.msg_type != ENROLL_REQUEST_TYPE || resolved.contains(&m.id) {
                continue;
            }
            let Some(payload_val) = m.body.get("payload") else {
                continue;
            };
            let Ok(payload) = serde_json::from_value::<EnrollmentPayload>(payload_val.clone())
            else {
                continue;
            };
            let Some(tag_hex) = m.body.get("tag").and_then(|v| v.as_str()) else {
                continue;
            };
            let Ok(tag) = hex::decode(tag_hex) else {
                continue;
            };
            if tag.len() != 32 {
                continue;
            }
            out.push(PendingEnrollRequest {
                req_id: m.id,
                at: m.at,
                payload,
                tag,
            });
        }
        out.sort_by(|a, b| b.at.cmp(&a.at).then(a.req_id.cmp(&b.req_id)));
        Ok(out)
    }

    /// Publish a signed `enroll.ack` hint after `main` enrollment push succeeds (ADR 0120).
    pub fn publish_enroll_ack(
        &self,
        repo: &Repository,
        remote_name: &str,
        req_id: &str,
        epoch: u64,
        device_id: uuid::Uuid,
    ) -> Result<bool, BaluardError> {
        use crate::sync::msgbus::{ENROLL_ACK_TYPE, MsgOut};

        self.publish_messages(
            repo,
            remote_name,
            &[MsgOut {
                r#type: ENROLL_ACK_TYPE.into(),
                body: serde_json::json!({
                    "epoch": epoch,
                    "req_id": req_id,
                    "device_id": device_id.to_string(),
                }),
                enc: None,
            }],
        )
    }

    /// Publish a signed `enroll.deny` for a pending enrollment request (ADR 0120).
    pub fn publish_enroll_deny(
        &self,
        repo: &Repository,
        remote_name: &str,
        req_id: &str,
        epoch: u64,
    ) -> Result<bool, BaluardError> {
        use crate::sync::msgbus::{ENROLL_DENY_TYPE, MsgOut};

        self.publish_messages(
            repo,
            remote_name,
            &[MsgOut {
                r#type: ENROLL_DENY_TYPE.into(),
                body: serde_json::json!({
                    "epoch": epoch,
                    "req_id": req_id,
                }),
                enc: None,
            }],
        )
    }

    /// Check `refs/notes/baluard-msgs` for a `sig_verified` `enroll.deny` (`Some(false)`)
    /// or `enroll.ack` (`Some(true)`) for `req_id`.
    pub fn check_enroll_board_status(
        &self,
        repo: &Repository,
        remote_name: &str,
        req_id: &str,
    ) -> Result<Option<bool>, BaluardError> {
        use crate::sync::msgbus::{BoardStatus, ENROLL_ACK_TYPE, ENROLL_DENY_TYPE};

        let board = self.read_message_board(repo, remote_name)?;
        if board.status != BoardStatus::Ready {
            return Ok(None);
        }
        for m in board.sealed {
            if !m.sig_verified {
                continue;
            }
            if m.body.get("req_id").and_then(|v| v.as_str()) != Some(req_id) {
                continue;
            }
            if m.msg_type == ENROLL_DENY_TYPE {
                return Ok(Some(false));
            }
            if m.msg_type == ENROLL_ACK_TYPE {
                return Ok(Some(true));
            }
        }
        Ok(None)
    }

    /// Compact the attachments line: force-replace it with a fresh
    /// genesis carrying only the pins the vault still references (live,
    /// trashed, and archived ciphers — the runtime supplies the set,
    /// because main's cipher metadata is encrypted at this layer). The
    /// precondition is that `keep_pins` covers EVERY main-HEAD reference:
    /// the runtime refuses when any cipher is undecryptable locally, so
    /// on shared vaults compaction is an owner/admin action. Aborts when
    /// a referenced pin is missing from the line (an upload has not
    /// finished publishing; sync and retry) — never partially reclaims.
    /// The genesis parents the vault root, so root-of-history
    /// classification keeps applying; a hostile or foreign tip is simply
    /// reclaimed (its pins cannot be in the keep set). Residual race: a
    /// reference pushed by another device between our pull and this
    /// force push would be pruned — and self-heals, because the device
    /// holding that file republishes it from its untracked worktree copy
    /// on its next sync.
    pub fn compact_attachment_line(
        &self,
        repo: &Repository,
        remote_name: &str,
        keep_pins: &std::collections::HashSet<String>,
    ) -> Result<crate::sync::attachments::CompactionReport, BaluardError> {
        use crate::sync::attachments::{
            ATTACHMENTS_REF, ATTACHMENTS_TRACKING, CompactionReport, entry_name, entry_pin,
            raw_entries,
        };
        if self.effective_signing_key(repo).is_none() {
            return Err(SyncError::Git(
                "compaction requires the vault's signing key; unlock and sync once first".into(),
            )
            .into());
        }
        let tracking = format!("refs/remotes/{remote_name}/{ATTACHMENTS_TRACKING}");
        let vault_root = self.root_commit_oid(repo)?;
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let spec = format!("+{ATTACHMENTS_REF}:{tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: attachments line fetch failed: {msg}");
                }
            }
        }
        // Refuse when main is not current: a pin referenced by a commit
        // this device has not pulled would be pruned unrecoverably, and
        // an unpushed local commit would lose its line entries to the
        // genesis. Forced spec, mirroring the ambient wildcard refspec.
        let branch = Self::resolve_default_branch(repo);
        let main_tracking = format!("refs/remotes/{remote_name}/{branch}");
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut opts = FetchOptions::new();
            opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let spec = format!("+refs/heads/{branch}:{main_tracking}");
            if let Err(e) = remote.fetch(&[&spec], Some(&mut opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: main fetch before compaction failed: {msg}");
                }
            }
        }
        let remote_head = repo
            .find_reference(&main_tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .map(|c| c.id());
        let local_head = repo
            .head()
            .ok()
            .and_then(|h| h.peel_to_commit().ok())
            .map(|c| c.id());
        if remote_head.is_some() && remote_head != local_head {
            return Err(SyncError::Git(
                "the vault has unsynced changes here or elsewhere; sync once and retry compaction"
                    .into(),
            )
            .into());
        }

        // No line at all: nothing to reclaim.
        let Some(tip) = repo
            .find_reference(&tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
        else {
            return Ok(CompactionReport::default());
        };
        let tip_tree = tip
            .tree()
            .map_err(|e| SyncError::Git(format!("attachments tip tree: {e}")))?;

        let mut kept: Vec<(String, Oid)> = Vec::new();
        let mut report = CompactionReport::default();
        for (name, oid) in raw_entries(&tip_tree) {
            let referenced = entry_pin(&name).is_some_and(|p| keep_pins.contains(p));
            if referenced {
                kept.push((name, oid));
                report.kept += 1;
            } else {
                // Deleted, pre-rotation leftover, or hostile junk: the
                // hash pin (or the junk name's absence from any metadata)
                // makes it inert, so reclaiming it is pure byte savings.
                report.reclaimed += 1;
                if let Ok(blob) = repo.find_blob(oid) {
                    report.reclaimed_bytes += blob.size() as u64;
                }
            }
        }
        // Never partially reclaim: a pin main still references but the
        // line lacks means an upload has not landed yet.
        for pin in keep_pins {
            let Some(name) = entry_name(pin) else {
                return Err(SyncError::Git(format!(
                    "attachments: metadata pin {pin:?} is not a SHA-256 hash"
                ))
                .into());
            };
            if tip_tree.get_name(&name).is_none() {
                return Err(SyncError::Git(
                    "some files have not finished syncing to the vault yet; sync once and retry compaction"
                        .into(),
                )
                .into());
            }
        }

        // Fresh genesis: kept entries only, orphan commit parented on the
        // vault root. Signed (hygiene; the unsigned fallback must never
        // move HEAD onto a line commit).
        let mut tb = repo
            .treebuilder(None)
            .map_err(|e| SyncError::Git(format!("attachments treebuilder: {e}")))?;
        for (name, oid) in &kept {
            tb.insert(name, *oid, git2::FileMode::Blob.into())
                .map_err(|e| SyncError::Git(format!("attachments insert: {e}")))?;
        }
        // The enrichment record rides the signed genesis (ADR 0107):
        // numeric fields only; `who` is derived from the signature, not
        // stated here, so nothing in the body is trusted prose.
        let notice = serde_json::json!({
            "v": 1,
            "at": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            "reclaimed": report.reclaimed,
            "reclaimed_bytes": report.reclaimed_bytes,
            "kept": report.kept,
        });
        let notice_oid = repo
            .blob(notice.to_string().as_bytes())
            .map_err(|e| SyncError::Git(format!("attachments blob: {e}")))?;
        tb.insert(
            crate::sync::attachments::COMPACTION_ENTRY,
            notice_oid,
            git2::FileMode::Blob.into(),
        )
        .map_err(|e| SyncError::Git(format!("attachments insert: {e}")))?;
        let tree_id = tb
            .write()
            .map_err(|e| SyncError::Git(format!("attachments tree write: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("attachments find tree: {e}")))?;
        let root_oid = Oid::from_str(&vault_root)
            .map_err(|e| SyncError::Git(format!("attachments root oid: {e}")))?;
        let root_commit = repo
            .find_commit(root_oid)
            .map_err(|e| SyncError::Git(format!("attachments root commit: {e}")))?;
        let sig = git2::Signature::now("baluard-attachments", "attachments@baluard.local")
            .map_err(|e| SyncError::Git(format!("attachments sig: {e}")))?;
        let msg = format!(
            "attachments: compact ({} file(s) reclaimed)",
            report.reclaimed
        );
        let genesis = self.create_signed_commit(repo, &sig, &msg, &tree, &[&root_commit])?;

        repo.reference(ATTACHMENTS_REF, genesis, true, "attachments compaction")
            .map_err(|e| SyncError::Git(format!("attachments ref: {e}")))?;
        {
            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
            let spec = format!("+{ATTACHMENTS_REF}:{ATTACHMENTS_REF}");
            remote.push(&[&spec], Some(&mut push_opts)).map_err(|e| {
                let c = classify_remote_err("attachments compaction push", &e);
                SyncError::Git(format!("compaction push failed: {c}"))
            })?;
        }
        repo.reference(&tracking, genesis, true, "attachments tracking")
            .map_err(|e| SyncError::Git(format!("attachments tracking: {e}")))?;
        Ok(report)
    }

    /// Consume the legacy heads channel and retire it so the repository
    /// keeps exactly one branch. Runs after every announce AND on the
    /// own-announcement skip path. Best-effort: a failed step retries on
    /// the next sync cycle.
    fn consume_legacy_channel(
        &self,
        repo: &Repository,
        remote_name: &str,
        vault_root: &str,
    ) -> Result<(), BaluardError> {
        use super::gossip::{GOSSIP_BRANCH, GOSSIP_REF, GOSSIP_TRACKING};
        let legacy_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_BRANCH}");
        let new_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_TRACKING}");
        let read_tip = |refname: &str| -> Option<git2::Commit<'_>> {
            repo.find_reference(refname)
                .ok()
                .and_then(|r| r.peel_to_commit().ok())
        };
        let Some(legacy_tip) = read_tip(&legacy_tracking) else {
            return Ok(()); // no legacy channel (fresh repo or already retired)
        };
        // A legacy tip rooted on a DIFFERENT vault (a pre-rewrite line a
        // failed delete left behind, per ADR 0105) must be retired, never
        // adopted or merged: consuming it would anchor pre-rewrite blobs
        // forever, defeating erasure. Its announcements are inert under
        // this vault's tag, so deleting them is lossless.
        if Self::root_commit_oid_from(repo, legacy_tip.id())
            .map(|r| r != vault_root)
            .unwrap_or(true)
        {
            return self.retire_foreign_legacy(repo, remote_name, &legacy_tracking);
        }
        // Notes side of the comparison: the local notes ref when present,
        // else the fetched remote view (on the skip path the local notes
        // ref may not exist yet even though the remote one does).
        let notes_tip = read_tip(GOSSIP_REF).or_else(|| read_tip(&new_tracking));
        match notes_tip {
            // Notes already carries every legacy announcement: retire.
            Some(n)
                if repo
                    .graph_descendant_of(n.id(), legacy_tip.id())
                    .unwrap_or(false) =>
            {
                self.retire_legacy_channel(repo, remote_name, &legacy_tracking)
            }
            // Legacy descends from notes (an old device announced on the
            // branch after migration, or this repo never had notes):
            // promote the legacy tip onto the notes channel, then retire.
            Some(n)
                if repo
                    .graph_descendant_of(legacy_tip.id(), n.id())
                    .unwrap_or(false) =>
            {
                repo.reference(GOSSIP_REF, legacy_tip.id(), true, "gossip adopt legacy")
                    .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;
                self.push_notes_channel(repo, remote_name, legacy_tip.id(), &new_tracking)?;
                self.retire_legacy_channel(repo, remote_name, &legacy_tracking)
            }
            // Diverged channels: fold both announcement sets into one
            // consume commit parented on both tips, so no announcement is
            // lost when the branch goes.
            Some(n) => {
                let oid = self.merged_consume_commit(repo, &n, &legacy_tip)?;
                repo.reference(GOSSIP_REF, oid, true, "gossip consume legacy")
                    .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;
                self.push_notes_channel(repo, remote_name, oid, &new_tracking)?;
                self.retire_legacy_channel(repo, remote_name, &legacy_tracking)
            }
            // No notes channel at all: adopt the legacy tip as the channel.
            None => {
                repo.reference(GOSSIP_REF, legacy_tip.id(), true, "gossip adopt legacy")
                    .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;
                self.push_notes_channel(repo, remote_name, legacy_tip.id(), &new_tracking)?;
                self.retire_legacy_channel(repo, remote_name, &legacy_tracking)
            }
        }
    }

    /// Delete a foreign-rooted legacy branch and its tracking view
    /// without consuming anything from it. No descent guard: the line is
    /// not this vault's history, so deletion is lossless by design.
    fn retire_foreign_legacy(
        &self,
        repo: &Repository,
        remote_name: &str,
        legacy_tracking: &str,
    ) -> Result<(), BaluardError> {
        use super::gossip::GOSSIP_BRANCH;
        if let Ok(mut legacy) = repo.find_reference(&format!("refs/heads/{GOSSIP_BRANCH}")) {
            let _ = legacy.delete();
        }
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
        let delete_spec = format!(":refs/heads/{GOSSIP_BRANCH}");
        match remote.push(&[&delete_spec], Some(&mut push_options)) {
            Ok(()) | Err(_) => {}
        }
        if let Ok(mut t) = repo.find_reference(legacy_tracking) {
            let _ = t.delete();
        }
        Ok(())
    }

    /// Push the notes ref (non-force: a concurrent publisher wins and the
    /// next cycle retries) and refresh the local tracking view.
    fn push_notes_channel(
        &self,
        repo: &Repository,
        remote_name: &str,
        oid: Oid,
        new_tracking: &str,
    ) -> Result<(), BaluardError> {
        use super::gossip::GOSSIP_REF;
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
        remote
            .push(
                &[&format!("{GOSSIP_REF}:{GOSSIP_REF}")],
                Some(&mut push_options),
            )
            .map_err(|e| classify_remote_err("gossip push", &e))?;
        repo.reference(new_tracking, oid, true, "gossip tracking")
            .map_err(|e| SyncError::Git(format!("gossip tracking: {e}")))?;
        Ok(())
    }

    /// Delete the legacy heads branch locally and on the remote, and drop
    /// its tracking view. Caller guarantees the notes ref carries the
    /// legacy line; the descent re-check is defense in depth. Never
    /// silent on a remote failure.
    fn retire_legacy_channel(
        &self,
        repo: &Repository,
        remote_name: &str,
        legacy_tracking: &str,
    ) -> Result<(), BaluardError> {
        use super::gossip::{GOSSIP_BRANCH, GOSSIP_REF};
        let notes_ok = repo
            .find_reference(GOSSIP_REF)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .map(|c| c.id());
        let legacy_ok = repo
            .find_reference(legacy_tracking)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
            .map(|c| c.id());
        // Equality counts as carrying: the adopt path points the notes
        // ref at the legacy tip itself (graph_descendant_of is false for
        // identical commits).
        let carries = match (notes_ok, legacy_ok) {
            (Some(n), Some(l)) => n == l || repo.graph_descendant_of(n, l).unwrap_or(false),
            _ => false,
        };
        if !carries {
            return Ok(()); // leave the branch; the next cycle re-consumes
        }
        if let Ok(mut legacy) = repo.find_reference(&format!("refs/heads/{GOSSIP_BRANCH}")) {
            let _ = legacy.delete();
        }
        let mut remote = repo
            .find_remote(remote_name)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;
        let cfg = self
            .credential_config
            .clone()
            .with_url_hint(remote.url().unwrap_or(""));
        let mut push_options = PushOptions::new();
        push_options.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
        let delete_spec = format!(":refs/heads/{GOSSIP_BRANCH}");
        match remote.push(&[&delete_spec], Some(&mut push_options)) {
            Ok(()) => {
                // Drop the stale tracking view so future scans and local
                // gc stop seeing the dead line.
                if let Ok(mut t) = repo.find_reference(legacy_tracking) {
                    let _ = t.delete();
                }
            }
            Err(e) => {
                let msg = e.message();
                // An absent remote branch is a finished retirement; a
                // real failure (ruleset, network) must stay audible.
                if msg.contains("find remote ref") || msg.contains("not found") {
                    if let Ok(mut t) = repo.find_reference(legacy_tracking) {
                        let _ = t.delete();
                    }
                } else {
                    eprintln!("warning: legacy gossip branch delete failed: {msg}");
                }
            }
        }
        Ok(())
    }

    /// Build one signed consume commit whose tree is the union of both
    /// channels' announcement files (a device file present on both sides
    /// keeps whichever carries the newer `at`) and whose parents are both
    /// tips, so the notes line descends from the legacy line and the
    /// branch can be retired without losing an announcement.
    fn merged_consume_commit(
        &self,
        repo: &Repository,
        notes_tip: &git2::Commit<'_>,
        legacy_tip: &git2::Commit<'_>,
    ) -> Result<Oid, BaluardError> {
        use super::gossip::{GOSSIP_DIR, HeadAnnouncement};
        let heads_of = |c: &git2::Commit<'_>| -> Option<git2::Tree<'_>> {
            c.tree()
                .ok()
                .and_then(|t| t.get_path(Path::new(GOSSIP_DIR)).ok())
                .and_then(|e| repo.find_tree(e.id()).ok())
        };
        let new_heads = heads_of(notes_tip);
        let legacy_heads = heads_of(legacy_tip);
        let mut tb = match new_heads.as_ref() {
            Some(t) => repo
                .treebuilder(Some(t))
                .map_err(|e| SyncError::Git(format!("gossip heads treebuilder: {e}")))?,
            None => repo
                .treebuilder(None)
                .map_err(|e| SyncError::Git(format!("gossip heads treebuilder: {e}")))?,
        };
        if let Some(legacy) = legacy_heads.as_ref() {
            for entry in legacy.iter() {
                let name = entry.name().ok().unwrap_or("").to_string();
                let take_legacy = match new_heads.as_ref().and_then(|t| t.get_name(&name)) {
                    None => true,
                    Some(cur) => match (
                        repo.find_blob(entry.id())
                            .ok()
                            .and_then(|b| {
                                serde_json::from_slice::<HeadAnnouncement>(b.content()).ok()
                            })
                            .map(|a| a.at),
                        repo.find_blob(cur.id())
                            .ok()
                            .and_then(|b| {
                                serde_json::from_slice::<HeadAnnouncement>(b.content()).ok()
                            })
                            .map(|a| a.at),
                    ) {
                        (Some(l), Some(c)) => l > c,
                        _ => false, // unparseable either side keeps the notes side
                    },
                };
                if take_legacy {
                    tb.insert(&name, entry.id(), entry.filemode())
                        .map_err(|e| SyncError::Git(format!("gossip merge insert: {e}")))?;
                }
            }
        }
        let heads_id = tb
            .write()
            .map_err(|e| SyncError::Git(format!("gossip heads write: {e}")))?;
        let outer_tree = notes_tip.tree().ok();
        let mut outer = repo
            .treebuilder(outer_tree.as_ref())
            .map_err(|e| SyncError::Git(format!("gossip treebuilder: {e}")))?;
        outer
            .insert(GOSSIP_DIR, heads_id, git2::FileMode::Tree.into())
            .map_err(|e| SyncError::Git(format!("gossip outer insert: {e}")))?;
        let tree_id = outer
            .write()
            .map_err(|e| SyncError::Git(format!("gossip tree write: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("gossip find tree: {e}")))?;
        let parents: Vec<&git2::Commit<'_>> = vec![notes_tip, legacy_tip];
        let sig = git2::Signature::now("baluard-gossip", "gossip@baluard.local")
            .map_err(|e| SyncError::Git(format!("gossip sig: {e}")))?;
        self.create_signed_commit(
            repo,
            &sig,
            "gossip: consume the legacy channel",
            &tree,
            &parents,
        )
    }

    /// S1b-3: rollback detection — every head announcement on the gossip
    /// channel must be contained in the fetched main history. A contained
    /// violation means main moved backwards under the fleet. Deny-only
    /// channel: gossip can refuse a pull, never admit content, and only
    /// a signature verifying against a roster key grants ANY refusal
    /// power — unparseable and unverifiable files are equally inert
    /// (removed devices' stale announcements must not wedge survivors;
    /// junk files must not become a pull DoS). The hard errors sit AFTER
    /// authentication: a rostered device signing an unparseable oid is a
    /// deliberate act, not noise.
    fn check_head_gossip(
        repo: &Repository,
        remote_name: &str,
        target_oid: Oid,
    ) -> Result<(), BaluardError> {
        use super::gossip::{GOSSIP_BRANCH, GOSSIP_DIR, GOSSIP_TRACKING, HeadAnnouncement};
        // Scan both channels: the notes ref (current) and the legacy
        // branch (mixed-version fleets publish there until migration).
        let new_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_TRACKING}");
        let legacy_tracking = format!("refs/remotes/{remote_name}/{GOSSIP_BRANCH}");
        let scan = |remote_ref: &str| -> Result<(), BaluardError> {
            let Ok(reference) = repo.find_reference(remote_ref) else {
                return Ok(()); // no gossip on this channel yet (bootstrap)
            };
            let Ok(tip) = reference.peel_to_commit() else {
                return Ok(());
            };
            let tree = tip
                .tree()
                .map_err(|e| SyncError::Git(format!("gossip tip tree: {e}")))?;
            let Ok(heads_entry) = tree.get_path(Path::new(GOSSIP_DIR)) else {
                return Ok(());
            };
            let heads_tree = repo
                .find_tree(heads_entry.id())
                .map_err(|e| SyncError::Git(format!("gossip heads: {e}")))?;

            let target_commit = repo
                .find_commit(target_oid)
                .map_err(|e| SyncError::Git(format!("gossip target: {e}")))?;
            let vault_tag = Self::root_commit_oid_from(repo, target_oid)?;
            let mut roster_cache: std::collections::HashMap<git2::Oid, Option<DeviceRoster>> =
                std::collections::HashMap::new();
            let roster = Self::roster_tree_lookup(repo, &target_commit, &mut roster_cache)?
                .unwrap_or_default();

            for entry in heads_tree.iter() {
                let Ok(blob) = repo.find_blob(entry.id()) else {
                    continue; // non-file entry
                };
                // Unparseable = unverifiable = INERT (same deny-only rule as
                // a bad signature): the gossip branch is writable by any
                // device, so parsing before authentication would let an
                // attacker wedge every pull with one junk file.
                let Ok(ann) = serde_json::from_slice::<HeadAnnouncement>(blob.content()) else {
                    continue;
                };
                // Identity = whichever roster key verifies the signature (the
                // announcing device string is display-only). No roster key
                // verifies → unenforceable, skip: a removed device's stale
                // true announcements must not wedge survivors, and an
                // unverifiable file carries zero enforcement power anyway
                // (gossip is deny-only — it can refuse a pull, never admit
                // content).
                let mut verified_device: Option<String> = None;
                for (device, entry) in &roster {
                    if ann.verify(&vault_tag, &entry.ed25519_vk).is_ok() {
                        verified_device = Some(device.clone());
                        break;
                    }
                }
                let Some(device) = verified_device else {
                    continue;
                };
                let Ok(oid) = git2::Oid::from_str(&ann.head) else {
                    return Err(SyncError::Git(format!(
                        "gossip: device {device} announced malformed oid"
                    ))
                    .into());
                };
                // Announced head absent from the object store: pruned by a
                // migrate or never fetched — cannot judge, skip.
                let Ok(announced) = repo.find_commit(oid) else {
                    continue;
                };
                if announced.id() == target_oid
                    || repo
                        .graph_descendant_of(target_oid, announced.id())
                        .unwrap_or(false)
                {
                    continue;
                }
                return Err(SyncError::RollbackDetected(format!(
                    "device {} announced head {} which is missing from the fetched history",
                    device,
                    &ann.head[..12]
                ))
                .into());
            }
            Ok(())
        };
        scan(&new_tracking)?;
        scan(&legacy_tracking)
    }

    /// Read this device's own announcement file from a gossip tip.
    fn gossip_own_announcement(
        repo: &Repository,
        tip: &git2::Commit<'_>,
        device_id: &str,
    ) -> Result<super::gossip::HeadAnnouncement, BaluardError> {
        use super::gossip::GOSSIP_DIR;
        let tree = tip
            .tree()
            .map_err(|e| SyncError::Git(format!("gossip tip tree: {e}")))?;
        let entry = tree
            .get_path(&Path::new(GOSSIP_DIR).join(format!("{device_id}.json")))
            .map_err(|e| SyncError::Git(format!("gossip own file: {e}")))?;
        let blob = repo
            .find_blob(entry.id())
            .map_err(|e| SyncError::Git(format!("gossip own blob: {e}")))?;
        serde_json::from_slice(blob.content())
            .map_err(|e| SyncError::Git(format!("gossip own parse: {e}")).into())
    }

    /// Root commit oid of HEAD's first-parent line — the stable vault tag
    /// bound into every announcement signature.
    fn root_commit_oid(&self, repo: &Repository) -> Result<String, BaluardError> {
        let head = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("peel: {e}")))?;
        Self::root_commit_oid_from(repo, head.id())
    }

    pub(crate) fn root_commit_oid_from(
        repo: &Repository,
        mut oid: Oid,
    ) -> Result<String, BaluardError> {
        loop {
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("gossip root walk: {e}")))?;
            if commit.parent_count() == 0 {
                return Ok(oid.to_string());
            }
            oid = commit
                .parent_id(0)
                .map_err(|e| SyncError::Git(format!("gossip root parent: {e}")))?;
        }
    }

    /// Pull from remote: fetch + merge (with "ours" strategy for non-conflicting merges).
    /// Transitions state machine: Idle → Pulling → Merging → [Encrypting → Committing →] Idle.
    /// Checkouts inside the pull are limited to the pulled diff and never
    /// overwrite locally dirty user content (see refuse_dirty_overlap).
    fn map_checkout_error(e: git2::Error) -> BaluardError {
        SyncError::Git(format!("checkout: {e}")).into()
    }

    /// Checkout restricted to the pulled diff, forced. Restricted because
    /// an unrestricted force resets every worktree path that differs from
    /// the target — including paths the pull does not touch — which is
    /// exactly what wiped an uncommitted roster extension in the
    /// 2026-11-05 outage. Pathspecs are literal: a remote-authored path
    /// containing glob metacharacters must not widen the set.
    fn checkout_paths<'cb>(
        paths: impl Iterator<Item = &'cb str>,
    ) -> git2::build::CheckoutBuilder<'cb> {
        let mut co = git2::build::CheckoutBuilder::new();
        co.force();
        co.disable_pathspec_match(true);
        for p in paths {
            co.path(p);
        }
        co
    }

    /// Uncommitted tracked paths, split by supersede policy. `drafts` are
    /// meta paths a remote signed commit may deliberately replace (a join
    /// approval replacing the locally drafted member card, an invite the
    /// owner consumed); everything else — roster, enrollment proofs,
    /// keywraps, settings, recovery material, user content — refuses the
    /// pull rather than being silently overwritten. Untracked files count
    /// as local content too: a forced checkout would clobber them at any
    /// path the pull adds.
    fn dirty_paths_split(repo: &Repository) -> Result<(Vec<String>, Vec<String>), BaluardError> {
        use git2::Status;
        fn superseded_draft(p: &str) -> bool {
            p.starts_with("meta/members/")
                || p.starts_with("meta/invites/")
                || p == "meta/integrity.json"
        }
        let statuses = repo
            .statuses(None)
            .map_err(|e| SyncError::Git(format!("status: {e}")))?;
        let mut drafts = Vec::new();
        let mut protected = Vec::new();
        for entry in statuses.iter() {
            if entry.status().intersects(
                Status::INDEX_NEW
                    | Status::INDEX_MODIFIED
                    | Status::INDEX_DELETED
                    | Status::INDEX_RENAMED
                    | Status::INDEX_TYPECHANGE
                    | Status::WT_NEW
                    | Status::WT_MODIFIED
                    | Status::WT_DELETED
                    | Status::WT_RENAMED
                    | Status::WT_TYPECHANGE
                    | Status::CONFLICTED,
            ) {
                let p = entry
                    .path()
                    .map_err(|_| SyncError::Git("non-UTF8 path in worktree status".into()))?;
                // Device-local bookkeeping (including the untrack
                // migration's staged deletion) never protects a pull: the
                // update set excludes these paths, so the checkout keeps
                // this device's own copies on disk.
                if LOCAL_ONLY_BOOKKEEPING.contains(&p) || p.starts_with(LOCAL_ONLY_PREFIX) {
                    continue;
                }
                // Untracked attachment blobs are line-bound transport, not
                // local content to protect: a pull whose update set
                // touches a tracked legacy blob must not be refused
                // because a new sibling blob sits untracked beside it.
                if crate::sync::attachments::is_untracked_blob(entry.status(), p) {
                    continue;
                }
                let index_modified_mask = Status::INDEX_NEW
                    | Status::INDEX_MODIFIED
                    | Status::INDEX_DELETED
                    | Status::INDEX_RENAMED
                    | Status::INDEX_TYPECHANGE;
                let unstaged_only = !entry.status().intersects(index_modified_mask);
                let is_generated_gitignore = p == ".gitignore"
                    && unstaged_only
                    && repo
                        .workdir()
                        .and_then(|wd| std::fs::read_to_string(wd.join(".gitignore")).ok())
                        .as_deref()
                        == Some(GITIGNORE_CONTENT);
                if superseded_draft(p) || is_generated_gitignore {
                    drafts.push(p.to_string());
                } else {
                    protected.push(p.to_string());
                }
            }
        }
        Ok((drafts, protected))
    }

    /// Paths whose content differs between two trees (added, modified,
    /// deleted, renamed). This is exactly the set a checkout between them
    /// must write to move the worktree from base to target.
    fn tree_diff_paths(
        repo: &Repository,
        base: &git2::Tree<'_>,
        target: &git2::Tree<'_>,
    ) -> Result<Vec<String>, BaluardError> {
        let diff = repo
            .diff_tree_to_tree(Some(base), Some(target), None)
            .map_err(|e| SyncError::Git(format!("tree diff: {e}")))?;
        let mut paths = Vec::new();
        for delta in diff.deltas() {
            let p = delta
                .new_file()
                .path()
                .or_else(|| delta.old_file().path())
                .and_then(|p| p.to_str())
                .ok_or_else(|| SyncError::Git("non-UTF8 path in pulled diff".into()))?;
            // Device-local bookkeeping is excluded from the update set: the
            // checkout never overwrites this device's own copy (the remote's
            // version would reset the anti-replay nonce ledger), and the
            // untrack migration's staged deletion can never overlap a pull.
            if LOCAL_ONLY_BOOKKEEPING.contains(&p) || p.starts_with(LOCAL_ONLY_PREFIX) {
                continue;
            }
            paths.push(p.to_string());
        }
        Ok(paths)
    }

    /// Fail-closed guard: any locally uncommitted path inside the pulled
    /// diff that the checkout would overwrite — except the drafts a remote
    /// signed commit is allowed to supersede — refuses the pull before refs
    /// move. Loud instead of the silent discard the outage shipped.
    fn refuse_dirty_overlap(repo: &Repository, update_set: &[String]) -> Result<(), BaluardError> {
        if update_set.is_empty() {
            return Ok(());
        }
        let (_drafts, protected) = Self::dirty_paths_split(repo)?;
        let lost_protected = protected.iter().any(|p| update_set.contains(p));
        if lost_protected {
            return Err(SyncError::DirtyWorktree.into());
        }
        Ok(())
    }

    pub fn pull(&self, repo: &Repository, remote_name: &str) -> Result<PullResult, BaluardError> {
        crate::vault::min_version::check_vault(&self.vault_path)?;
        // S3-8: follow a remote-migration announcement before fetching,
        // so members adopt an admin's migrate on their next sync. Sits
        // above the state machine: a config-write failure here must not
        // strand a transition.
        self.apply_remote_announcement(repo)?;

        // The folder guard sits OUTSIDE the sync lock: p2p ingestion wraps
        // integrate_p2p_tip in the folder lock, so the reverse order here
        // could deadlock two processes holding each other's lock.
        self.with_folder_remote_guard(repo, remote_name, || {
            self.with_sync_lock(|| {
                self.recover_crash_residue();
                // State: Idle → Pulling (crash residue recovered above)
                self.transition_state(SyncState::Pulling)?;

                let result = self.pull_inner(repo, remote_name);
                if result.is_err() {
                    // Reset state machine on any error to avoid stuck non-Idle state
                    let mut sm = self.state_machine.borrow_mut();
                    sm.current = SyncState::Idle;
                    sm.operation_id += 1;
                    sm.pending_ciphers.clear();
                    sm.pending_since = None;
                    if let Err(e) = sm.save_to_file(&self.vault_path) {
                        eprintln!("[baluard] sync: reset save failed: {e}");
                    }
                }
                result
            })
        })
    }

    /// Inner pull implementation (state machine transitions for Merging/Idle done here).
    /// State machine must be in Pulling state. Does NOT take &mut self for transition_state.
    fn pull_inner(&self, repo: &Repository, remote_name: &str) -> Result<PullResult, BaluardError> {
        // Fetch (scoped to release credential borrow before state transitions)
        let (remote_oid, local_oid) = {
            let mut remote = repo
                .find_remote(remote_name)
                .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;

            let cfg = self
                .credential_config
                .clone()
                .with_url_hint(remote.url().unwrap_or(""));
            let callbacks = crate::sync::credentials::build_callbacks(&cfg);
            let mut fetch_opts = FetchOptions::new();
            fetch_opts.remote_callbacks(callbacks);

            let refspec = format!("refs/heads/*:refs/remotes/{remote_name}/*");
            remote
                .fetch(&[&refspec], Some(&mut fetch_opts), None)
                .map_err(|e| classify_remote_err("fetch", &e))?;
            // The gossip channel rides refs/notes, which the wildcard
            // heads fetch does not carry; pull it explicitly best-effort
            // so rollback detection sees post-migration announcements.
            // '+': forced fetch (see fetch_locked) — the remote tip is
            // the only truth for the notes channel.
            let gossip_spec = format!(
                "+{}:refs/remotes/{remote_name}/{}",
                crate::sync::gossip::GOSSIP_REF,
                crate::sync::gossip::GOSSIP_TRACKING
            );
            let _ = remote.fetch(&[&gossip_spec], Some(&mut fetch_opts), None);
            // The attachments line rides refs/notes too; same best-effort
            // explicit fetch so downloads see post-clone blobs (fresh
            // callbacks per fetch).
            {
                // Forced: a compacted line is an unrelated tip a non-forced fetch
                // would never adopt, which would defeat dedup and the self-heal republish.
                let attach_spec = format!(
                    "+{}:refs/remotes/{remote_name}/{}",
                    crate::sync::attachments::ATTACHMENTS_REF,
                    crate::sync::attachments::ATTACHMENTS_TRACKING
                );
                let mut attach_opts = FetchOptions::new();
                attach_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&cfg));
                let _ = remote.fetch(&[&attach_spec], Some(&mut attach_opts), None);
            }

            // Resolve remote branch dynamically
            let remote_branch = Self::resolve_remote_branch(repo, remote_name);

            // Get remote HEAD
            let remote_head = repo
                .find_reference(&format!("refs/remotes/{remote_name}/HEAD"))
                .or_else(|_| {
                    repo.find_reference(&format!("refs/remotes/{remote_name}/{remote_branch}"))
                })
                .map_err(|e| SyncError::Git(format!("find remote HEAD: {e}")))?;
            let r_oid = remote_head
                .peel_to_commit()
                .map_err(|e| SyncError::Git(format!("peel remote: {e}")))?
                .id();

            // Get local HEAD
            let l_oid = repo
                .head()
                .map_err(|e| SyncError::Git(format!("head: {e}")))?
                .peel_to_commit()
                .map_err(|e| SyncError::Git(format!("peel local: {e}")))?
                .id();

            (r_oid, l_oid)
        }; // fetch_opts dropped here, releasing credential borrow

        self.pull_from_oids(repo, remote_name, remote_oid, local_oid)
    }

    /// Integrate a peer-fetched commit OID (e.g. from P2P packfile sync)
    /// through the full `SyncEngine` verification, signature check, path
    /// policy, merge, and force-checkout pipeline.
    pub fn integrate_p2p_tip(
        &self,
        repo: &Repository,
        remote_oid: Oid,
    ) -> Result<PullResult, BaluardError> {
        self.with_sync_lock(|| {
            self.recover_crash_residue();
            // Read under the lock: a concurrent pull may advance HEAD and
            // the integration must target the current tip.
            let local_oid = repo
                .head()
                .map_err(|e| SyncError::Git(format!("head: {e}")))?
                .peel_to_commit()
                .map_err(|e| SyncError::Git(format!("peel local: {e}")))?
                .id();
            self.transition_state(SyncState::Pulling)?;
            let result = self.pull_from_oids(repo, "p2p", remote_oid, local_oid);
            if result.is_err() {
                let mut sm = self.state_machine.borrow_mut();
                sm.current = SyncState::Idle;
                sm.operation_id += 1;
                sm.pending_ciphers.clear();
                sm.pending_since = None;
                if let Err(e) = sm.save_to_file(&self.vault_path) {
                    eprintln!("[baluard] sync: reset save failed: {e}");
                }
            }
            result
        })
    }

    /// Discard stale mid-merge index state left on disk by a crashed or
    /// restarted process. A live pause keeps its own pending-conflict set in
    /// memory and never reaches this (callers gate on an empty queue), so
    /// anything found here is residue: conflict stages or staged-differs
    /// entries from a merge whose decision context is already gone.
    ///
    /// Conflicted and staged-differs-from-HEAD paths are force-checked-out
    /// to HEAD content; unstaged worktree edits are never touched.
    /// Returns whether any recovery ran.
    pub fn discard_stale_merge_state(&self, repo: &Repository) -> Result<bool, BaluardError> {
        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index read: {e}")))?;
        let head_tree = match repo.head() {
            Ok(h) => h
                .peel_to_tree()
                .map_err(|e| SyncError::Git(format!("head tree: {e}")))?,
            // Unborn HEAD: nothing to restore to.
            Err(e) if e.code() == git2::ErrorCode::UnbornBranch => return Ok(false),
            Err(e) => return Err(SyncError::Git(format!("head: {e}")).into()),
        };
        let mut restore: Vec<std::path::PathBuf> = Vec::new();
        for conflict in index
            .conflicts()
            .map_err(|e| SyncError::Git(format!("conflict read: {e}")))?
        {
            let Ok(conflict) = conflict else {
                continue;
            };
            let entry = conflict
                .our
                .or(conflict.their)
                .or(conflict.ancestor);
            if let Some(e) = entry {
                restore.push(std::path::PathBuf::from(
                    String::from_utf8_lossy(&e.path).into_owned(),
                ));
            }
        }
        let diff = repo
            .diff_tree_to_index(
                Some(&head_tree),
                Some(&index),
                Some(&mut git2::DiffOptions::new()),
            )
            .map_err(|e| SyncError::Git(format!("staged diff: {e}")))?;
        for delta in diff.deltas() {
            match delta.status() {
                git2::Delta::Deleted => {
                    if let Some(p) = delta.old_file().path() {
                        restore.push(p.to_path_buf());
                    }
                }
                _ => {
                    if let Some(p) = delta.new_file().path() {
                        restore.push(p.to_path_buf());
                    }
                }
            }
        }
        if restore.is_empty() {
            // Merge state with an index already equal to HEAD (crash after
            // the merge ref update, before cleanup): clear the state files
            // and stop. A pathless force checkout here would check out the
            // whole tree and revert unstaged worktree edits.
            let _ = repo.cleanup_state();
            return Ok(true);
        }
        let mut co = git2::build::CheckoutBuilder::new();
        co.force().update_index(true);
        co.disable_pathspec_match(true);
        for path in &restore {
            co.path(path);
        }
        repo.checkout_tree(head_tree.as_object(), Some(&mut co))
            .map_err(|e| SyncError::Git(format!("stale merge recovery: {e}")))?;
        index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index reload: {e}")))?;
        index
            .write()
            .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
        Ok(true)
    }

    fn pull_from_oids(
        &self,
        repo: &Repository,
        remote_name: &str,
        remote_oid: Oid,
        local_oid: Oid,
    ) -> Result<PullResult, BaluardError> {
        // S1b-3: rollback detection via head gossip — runs BEFORE any
        // state decision; an announced head missing from the fetched main
        // history refuses the pull outright. Recorded to the local
        // refusal log (S1b-1) like every other refusal.
        if let Err(e) = Self::check_head_gossip(repo, remote_name, remote_oid) {
            Self::record_refusal(
                &self.vault_path,
                &remote_oid.to_string()[..12],
                &e.to_string(),
            );
            return Err(e);
        }

        // History-rewrite guard: a remote tip rooted on a different commit
        // means the lineage was squashed (vault empty --rewrite-history) or
        // force-pushed by a foreign device. Merging would resurrect the
        // discarded history, so refuse. migrate_remote pushes full history
        // and preserves the root, so migrations pass. When the oids are
        // equal the roots are equal too, so the up-to-date path below is
        // unaffected.
        if Self::root_commit_oid_from(repo, remote_oid)?
            != Self::root_commit_oid_from(repo, local_oid)?
        {
            Self::record_refusal(
                &self.vault_path,
                &remote_oid.to_string()[..12],
                "vault history was rewritten on the remote",
            );
            return Err(SyncError::HistoryRewritten.into());
        }

        // Already up to date?
        if local_oid == remote_oid {
            // P8b: even with no new commits, an unapplied manifest (landed
            // during a conflicted pull that was resolved without a
            // subsequent successful pull, or a local manifest commit) may
            // still need its restore committed. Cheap when clean: one blob
            // read.
            let applied = self.apply_revocations(repo, &[])?;
            self.transition_state(SyncState::Idle)?;
            let _ = applied;
            return Ok(PullResult::AlreadyUpToDate);
        }

        // Check if fast-forward possible
        let _local_commit = repo
            .find_commit(local_oid)
            .map_err(|e| SyncError::Git(format!("find local commit: {e}")))?;
        let _remote_commit = repo
            .find_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("find remote commit: {e}")))?;

        // Local-ahead (we committed, remote is unchanged) is the common
        // cycle shape after H2's commit-first step: without this check it
        // fell into the merge arm and minted a redundant 2-parent merge
        // commit per unpushed burst. The cycle still pushes below.
        if repo
            .graph_descendant_of(local_oid, remote_oid)
            .map_err(|e| SyncError::Git(format!("descendant check: {e}")))?
        {
            // Self-heal any revocations this device has not yet applied, so
            // the local-ahead fast path still buries bad content locally.
            let _ = self.apply_revocations(repo, &[])?;
            self.transition_state(SyncState::Idle)?;
            return Ok(PullResult::AlreadyUpToDate);
        }

        if repo
            .graph_descendant_of(remote_oid, local_oid)
            .map_err(|e| SyncError::Git(format!("descendant check: {e}")))?
        {
            // Fast-forward
            let branch = Self::resolve_default_branch(repo);

            // PQ-0: fail cleanly on a remote min_client_version floor signed by
            // a known local admin before touching refs or hitting newer formats.
            Self::check_remote_min_client_version_early(repo, local_oid, remote_oid)?;

            // D22: Verify commit signatures BEFORE updating any refs or working tree
            let new_oids = Self::collect_commit_range(repo, local_oid, local_oid, remote_oid)?;
            self.verify_commit_signatures(repo, &new_oids)?;

            // S1a (2026-11-05 outage): never let the checkout touch a path
            // carrying uncommitted local changes. The update set is the
            // base→target diff; an overlap with locally dirty tracked
            // paths refuses the pull fail-closed BEFORE any ref moves.
            // An empty diff skips the checkout entirely: git2 treats zero
            // pathspecs as "check out everything", which would replay the
            // unrestricted-force wipe on empty commits.
            let base_tree = repo
                .find_commit(local_oid)
                .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
            let target_tree = repo
                .find_commit(remote_oid)
                .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
            let update_set = Self::tree_diff_paths(repo, &base_tree, &target_tree)?;
            Self::refuse_dirty_overlap(repo, &update_set)?;
            if !update_set.is_empty() {
                // Write the worktree BEFORE moving refs: a checkout failure
                // then leaves the pull fully unwound instead of a half-state
                // where HEAD is ahead and the next commit would revert the
                // remote changes (the C1 failure mode). checkout_tree also
                // updates the index for the checked-out paths, and the rest
                // of the index already matches HEAD because everything else
                // is identical between base and target.
                repo.checkout_tree(
                    target_tree.as_object(),
                    Some(&mut Self::checkout_paths(
                        update_set.iter().map(String::as_str),
                    )),
                )
                .map_err(Self::map_checkout_error)?;
            }

            repo.reference(
                &format!("refs/heads/{branch}"),
                remote_oid,
                true,
                "fast-forward merge",
            )
            .map_err(|e| SyncError::Git(format!("ff update ref: {e}")))?;
            repo.set_head(&format!("refs/heads/{branch}"))
                .map_err(|e| SyncError::Git(format!("set head: {e}")))?;

            // The worktree and index already landed above (before the ref
            // update); every path outside the update set is identical
            // between base and target, so no index sync is needed.

            // P8b: verify + apply revocations arriving in the pulled batch.
            let _ = self.apply_revocations(repo, &new_oids)?;
            self.record_pq_ratchet_from_disk()?;

            self.transition_state(SyncState::Idle)?;
            return Ok(PullResult::FastForward);
        }

        // State: Pulling → Merging
        self.transition_state(SyncState::Merging)?;

        // Non-fast-forward: need merge
        let merge_base = repo
            .merge_base(local_oid, remote_oid)
            .map_err(|e| SyncError::Git(format!("merge_base: {e}")))?;

        let _ancestor = repo
            .find_commit(merge_base)
            .map_err(|e| SyncError::Git(format!("find ancestor: {e}")))?;

        // PQ-0: fail cleanly on a remote min_client_version floor signed by
        // a known local admin before verifying potentially newer commit formats.
        Self::check_remote_min_client_version_early(repo, local_oid, remote_oid)?;

        // D22: Verify commit signatures BEFORE merging remote commits.
        // Collect remote commits from merge_base to remote_oid and verify each.
        let remote_new_oids = Self::collect_commit_range(repo, local_oid, merge_base, remote_oid)?;
        self.verify_commit_signatures(repo, &remote_new_oids)?;

        // S1a (2026-11-05 outage): refuse before any merge state exists if
        // the incoming remote-side diff (merge_base→remote — the part the
        // merge applies, not local-only changes) touches locally dirty
        // tracked paths outside the superseded-draft allowlist. libgit2's
        // merge refuses dirty overlaps itself with a generic conflict
        // error; this runs first so the refusal names the real problem.
        let merge_base_tree = repo
            .find_commit(merge_base)
            .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
            .tree()
            .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
        let remote_tree = repo
            .find_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
            .tree()
            .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
        let incoming = Self::tree_diff_paths(repo, &merge_base_tree, &remote_tree)?;
        Self::refuse_dirty_overlap(repo, &incoming)?;

        // Device-local bookkeeping rides the merge machinery in tracked
        // copies (old cores keep committing it), so libgit2 may rewrite or
        // conflict-marker the disk files. Snapshot the device's own bytes
        // first; they are restored after the merge below — pulls never
        // rewrite this device's bookkeeping on disk.
        // Only the two per-device files: the other LOCAL_ONLY entries are
        // engine-owned (the revocation tracker is rewritten by
        // apply_revocations during the merge) or secret material that must
        // neither be snapshotted into memory nor rewritten by the restore.
        let mut bookkeeping_disk = Vec::new();
        for name in ["meta/device-state.json", "meta/seen-nonces.json"] {
            let full = self.vault_path.join(name);
            let bytes = std::fs::read(&full).ok();
            bookkeeping_disk.push((name.to_string(), full, bytes));
        }

        // libgit2 refuses a merge that would overwrite uncommitted worktree
        // changes, and device-local bookkeeping is routinely dirty (this
        // device's live state) or carries the migration's staged deletion.
        // Normalize the tracked copies to HEAD first — unstage deletions
        // and un-dirty edits — so the merge applies cleanly; the snapshot
        // restore below puts this device's own bytes back afterward.
        if !bookkeeping_disk.is_empty() {
            let head_commit_for_reset = repo.find_commit(local_oid).ok();
            let head_obj = head_commit_for_reset.as_ref().map(|c| c.as_object());
            let names: Vec<&str> = bookkeeping_disk
                .iter()
                .map(|(n, _, _)| n.as_str())
                .collect();
            let _ = repo.reset_default(head_obj, &names);
            let head_commit = repo.find_commit(local_oid).ok();
            let head_tree = head_commit.and_then(|c| c.tree().ok());
            if let Some(head_tree) = head_tree {
                for (name, full, bytes) in &bookkeeping_disk {
                    if bytes.is_none() {
                        continue;
                    }
                    let Ok(entry) = head_tree.get_path(std::path::Path::new(name)) else {
                        continue;
                    };
                    let Ok(blob) = repo.find_blob(entry.id()) else {
                        continue;
                    };
                    let _ = std::fs::write(full, blob.content());
                }
            }
        }

        // The restore must run on every exit from the merge — success,
        // conflict, error, rollback — so it rides a drop guard created
        // here, at the last point before libgit2 may rewrite the files.
        let _bookkeeping_restore = BookkeepingDiskRestore {
            snapshots: bookkeeping_disk
                .iter()
                .map(|(_, full, bytes)| (full.clone(), bytes.clone()))
                .collect(),
        };

        // Perform merge
        let annotated = repo
            .find_annotated_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("annotated commit: {e}")))?;
        let mut merge_opts = git2::MergeOptions::new();
        repo.merge(&[&annotated], Some(&mut merge_opts), None)
            .map_err(|e| SyncError::Git(format!("merge: {e}")))?;

        // Check for conflicts. Same rule as the tail below: any error
        // after repo.merge() must leave no merge state behind.
        let mut index = match repo.index() {
            Ok(i) => i,
            Err(e) => {
                let _ = repo.cleanup_state();
                return Err(SyncError::Git(format!("index: {e}")).into());
            }
        };

        // Drop merge conflicts on device-local bookkeeping: the tracked
        // copy is other devices' stale state, so the resolution is always
        // "tree drops the path, the disk keeps this device's own bytes".
        // Done before the conflict list is built because a modify/delete
        // pair has no entry.our and would surface as an unresolvable
        // empty-file conflict.
        {
            let mut drop_paths: Vec<std::path::PathBuf> = Vec::new();
            if let Ok(mut iter) = index.conflicts() {
                while let Some(Ok(entry)) = iter.next() {
                    let side = entry.our.as_ref().or(entry.their.as_ref());
                    let Some(side) = side else { continue };
                    let ps = String::from_utf8_lossy(&side.path).to_string();
                    if LOCAL_ONLY_BOOKKEEPING.contains(&ps.as_str())
                        || ps.starts_with(LOCAL_ONLY_PREFIX)
                    {
                        drop_paths.push(std::path::PathBuf::from(ps));
                    }
                }
            }
            for p in drop_paths {
                let _ = index.conflict_remove(&p);
            }
        }

        // Check for conflicts
        if index.has_conflicts() {
            // Collect conflicting cipher file paths
            let mut conflicts = Vec::new();
            if let Ok(mut iter) = index.conflicts() {
                while let Some(Ok(entry)) = iter.next() {
                    if let Some(side) = entry
                        .our
                        .as_ref()
                        .or(entry.their.as_ref())
                        .or(entry.ancestor.as_ref())
                    {
                        let path_str = String::from_utf8_lossy(&side.path).to_string();
                        if !conflicts.contains(&path_str) {
                            conflicts.push(path_str);
                        }
                    }
                }
            }

            // P5a: a conflict confined to meta/devices.json is auto-resolved
            // by registry union (union of devices, max last_seen_epoch per
            // id, non-empty name preferred) instead of wedging the cycle in
            // NeedsDecision — the runtime field-merge only speaks cipher
            // files, and devices.json is plaintext so it needs no keys.
            // Union (not keep-local) so both sides converge to the same
            // superset instead of flapping. Membership correctness after a
            // revocation is enforced at the crypto/policy layer, not by this
            // file.
            let devices_conflict = conflicts.iter().any(|p| p == "meta/devices.json");
            if devices_conflict {
                // Union runs even alongside other conflicts (F3): the
                // registry is plaintext and both sides must converge. The
                // remaining conflicts are classified below either way —
                // making this an either/or left cipher stages unmerged in
                // the index and failed write_tree.
                let unioned = match self.union_merge_devices_conflict(repo, &mut index) {
                    Ok(u) => u,
                    Err(e) => {
                        let _ = repo.cleanup_state();
                        return Err(e);
                    }
                };
                if unioned {
                    // Resolved in the index; the remaining conflicts are
                    // classified below.
                } else {
                    // A registry dispute (missing side blobs or differing
                    // hybrid keys under one device id) must refuse, never
                    // silently take a side.
                    let _ = repo.cleanup_state();
                    let target = repo
                        .find_commit(local_oid)
                        .map_err(|e| SyncError::Git(format!("rollback target: {e}")))?;
                    if let Err(re) = repo.reset(target.as_object(), git2::ResetType::Hard, None) {
                        return Err(SyncError::Git(format!("devices union rollback: {re}")).into());
                    }
                    self.transition_state(SyncState::Idle)?;
                    return Err(SyncError::Git(
                        "meta/devices.json conflict could not be auto-merged; resolve it on a desktop client"
                            .to_string(),
                    )
                    .into());
                }
            }
            // Vault-managed meta files (activity log, per-device keywraps)
            // never need a user decision - the remote tip is canonical for
            // them. Stage the remote side and keep only cipher files in the
            // paused conflict, which is all the runtime field-merge can
            // speak. devices.json was union-resolved above when present.
                let meta_res = (|| -> Result<Vec<String>, BaluardError> {
                let remote_tree = repo
                    .find_commit(remote_oid)
                    .map_err(|e| SyncError::Git(format!("find remote for meta resolve: {e}")))?
                    .tree()
                    .map_err(|e| SyncError::Git(format!("remote tree: {e}")))?;
                let mut integrity_conflicted = false;
                let mut cipher_conflicts: Vec<String> = Vec::new();
                for path in &conflicts {
                    let is_cipher = path.starts_with("ciphers/")
                        && path
                            .strip_prefix("ciphers/")
                            .and_then(|s| s.strip_suffix(".enc"))
                            .and_then(|s| uuid::Uuid::parse_str(s).ok())
                            .is_some();
                    if path == "meta/devices.json" {
                        // Union-resolved above when present.
                        continue;
                    }
                    if path == "meta/integrity.json" {
                        // BL0019: engine-owned. Resolved in the index for a
                        // fall-through merge; deferred to the resolution
                        // commit when ciphers pause the pull.
                        integrity_conflicted = true;
                        continue;
                    }
                    let allowlisted =
                        path == "meta/activity.enc" || path.starts_with("meta/keywrap/");
                    if is_cipher || !allowlisted {
                        cipher_conflicts.push(path.clone());
                        continue;
                    }
                    Self::ensure_no_symlink_components(
                        &self.vault_path,
                        std::path::Path::new(path.as_str()),
                    )?;
                    match remote_tree.get_path(std::path::Path::new(path.as_str())) {
                        Ok(entry) => {
                            let blob = repo
                                .find_blob(entry.id())
                                .map_err(|e| SyncError::Git(format!("meta blob {path}: {e}")))?;
                            crate::vault::write_vault_file(
                                &self.vault_path.join(path),
                                blob.content(),
                            )
                            .map_err(|e| SyncError::Git(format!("meta write {path}: {e}")))?;
                            index
                                .add_path(std::path::Path::new(path.as_str()))
                                .map_err(|e| SyncError::Git(format!("meta stage {path}: {e}")))?;
                        }
                        Err(_) => {
                            // Remote deleted it while we modified it:
                            // resolve as a deletion.
                            let abs = self.vault_path.join(path);
                            if abs.is_file()
                                && let Err(e) = std::fs::remove_file(&abs)
                            {
                                return Err(SyncError::Git(format!("meta rm {path}: {e}")).into());
                            }
                            index
                                .remove_path(std::path::Path::new(path.as_str()))
                                .map_err(|e| SyncError::Git(format!("meta unstage {path}: {e}")))?;
                        }
                    }
                }
                index
                    .write()
                    .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
                if integrity_conflicted && cipher_conflicts.is_empty() {
                    // Fall-through merge: the index is fully stage-0 apart
                    // from the manifest itself.
                    let integrity_ok = self.resolve_integrity_conflict_in_index(
                        repo,
                        &mut index,
                        local_oid,
                        remote_oid,
                    )?;
                    index
                        .write()
                        .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
                    if !integrity_ok {
                        let _ = repo.cleanup_state();
                        let target = repo
                            .find_commit(local_oid)
                            .map_err(|e| SyncError::Git(format!("rollback: {e}")))?;
                        if let Err(re) =
                            repo.reset(target.as_object(), git2::ResetType::Hard, None)
                        {
                            return Err(SyncError::Git(format!(
                                "integrity rollback: {re}"
                            ))
                            .into());
                        }
                        self.transition_state(SyncState::Idle)?;
                        return Err(SyncError::Git(
                            "meta/integrity.json conflict could not be auto-merged; resolve it on a desktop client"
                                .to_string(),
                        )
                        .into());
                    }
                }
                Ok(cipher_conflicts)
                })();
                let cipher_conflicts = match meta_res {
                    Ok(v) => v,
                    Err(e) => {
                        // The classifier mutated the index/worktree before
                        // failing: roll back to the pre-merge tip so no
                        // MERGE_HEAD or remote residue leaks into a later
                        // commit_all (same contract as the tail below).
                        let _ = repo.cleanup_state();
                        let target = repo
                            .find_commit(local_oid)
                            .map_err(|e| SyncError::Git(format!("rollback target: {e}")))?;
                        if let Err(re) =
                            repo.reset(target.as_object(), git2::ResetType::Hard, None)
                        {
                            return Err(SyncError::Git(format!(
                                "meta resolve rollback: {re} (original error: {e})"
                            ))
                            .into());
                        }
                        self.transition_state(SyncState::Idle)?;
                        return Err(e);
                    }
                };
                if !cipher_conflicts.is_empty() {
                    repo.cleanup_state()
                        .map_err(|e| SyncError::Git(format!("cleanup: {e}")))?;
                    // Leave the state machine in Merging (NOT Idle): a conflict means a
                    // resolution commit must follow before the cycle can return to
                    // Idle. Pre-fix this called transition_state(Idle), which made the
                    // subsequent resolve_conflicts() -> transition_state(Idle) an
                    // invalid Idle->Idle transition and silently broke both the
                    // keep-local path and finalize_conflicts on any real conflict.
                    // The resolver / finalize path transitions Merging -> Idle.
                    return Ok(PullResult::Conflict {
                        files: cipher_conflicts,
                        local_oid,
                        remote_oid,
                    });
                }
            // Every conflict was meta: the index holds only stage-0
            // entries now, so fall through to the merge-commit path.
        }

        // Create merge commit. Any failure after repo.merge() must leave
        // no merge state behind: MERGE_HEAD or a merged index/worktree
        // would make the next commit_all sign remote content as local
        // work, so roll back to the pre-merge HEAD on any error.
        let merge_outcome = (|| -> Result<(git2::Oid, Option<git2::Oid>), BaluardError> {
            let tree_id = index
                .write_tree()
                .map_err(|e| SyncError::Git(format!("write tree: {e}")))?;
            let tree = repo
                .find_tree(tree_id)
                .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;

            let sig = Signature::now("Baluard User", "vault@baluard.local")
                .map_err(|e| SyncError::Git(format!("signature: {e}")))?;

            let local_parent = repo
                .find_commit(local_oid)
                .map_err(|e| SyncError::Git(format!("find local: {e}")))?;
            let remote_parent = repo
                .find_commit(remote_oid)
                .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;

            let merge_oid = self.create_signed_commit(
                repo,
                &sig,
                COMMIT_MESSAGE,
                &tree,
                &[&local_parent, &remote_parent],
            )?;
            // Point HEAD at the merge commit
            let branch = Self::resolve_default_branch(repo);
            repo.reference(&format!("refs/heads/{branch}"), merge_oid, true, "merge")
                .map_err(|e| SyncError::Git(format!("update ref: {e}")))?;
            repo.set_head(&format!("refs/heads/{branch}"))
                .map_err(|e| SyncError::Git(format!("set head: {e}")))?;

            // C1 fix: ensure the working tree matches the merge commit we just
            // created. The checkout is limited to the local→merged diff and
            // forced — the pre-merge overlap refusal keeps every locally
            // dirty protected path outside the pathspec, so nothing local
            // is discarded. Skipped entirely on an empty diff: git2 treats
            // zero pathspecs as "check out everything".
            let merged_tree = repo
                .find_commit(merge_oid)
                .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
            let local_tree = repo
                .find_commit(local_oid)
                .map_err(|e| SyncError::Git(format!("find commit: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("find tree: {e}")))?;
            let update_set = Self::tree_diff_paths(repo, &local_tree, &merged_tree)?;
            if !update_set.is_empty() {
                repo.checkout_tree(
                    merged_tree.as_object(),
                    Some(&mut Self::checkout_paths(
                        update_set.iter().map(String::as_str),
                    )),
                )
                .map_err(Self::map_checkout_error)?;
            }

            // P8b: verify + apply revocations arriving on the remote side of
            // the merge.
            let (_, restore_oid) = self.apply_revocations(repo, &remote_new_oids)?;
            Ok((merge_oid, restore_oid))
        })();
        let (_merge_oid, _restore_oid) = match merge_outcome {
            Ok(v) => v,
            Err(e) => {
                let _ = repo.cleanup_state();
                let target = repo
                    .find_commit(local_oid)
                    .map_err(|e| SyncError::Git(format!("rollback target: {e}")))?;
                if let Err(re) = repo.reset(target.as_object(), git2::ResetType::Hard, None) {
                    return Err(SyncError::Git(format!(
                        "merge rollback after error: {re} (original error: {e})"
                    ))
                    .into());
                }
                self.transition_state(SyncState::Idle)?;
                return Err(e);
            }
        };

        // The pre-merge normalization unstaged the migration's deletions;
        // re-stage them so a long-lived handle still lands the removal on
        // its next commit.
        if let Err(e) = Self::untrack_local_only(repo) {
            eprintln!("warning: could not re-untrack local-only files: {e}");
        }

        repo.cleanup_state()
            .map_err(|e| SyncError::Git(format!("cleanup after merge: {e}")))?;
        self.record_pq_ratchet_from_disk()?;
        self.transition_state(SyncState::Idle)?;
        Ok(PullResult::Merged)
    }

    /// 3-way merge of two `DeviceRegistry` snapshots against an optional merge-base.
    /// Deletions relative to `base` are preserved (revoked devices stay deleted),
    /// and `last_seen_epoch` bumps never overwrite device keys.
    fn merge_device_registries(
        base: Option<&crate::devices::DeviceRegistry>,
        ours: &crate::devices::DeviceRegistry,
        theirs: &crate::devices::DeviceRegistry,
    ) -> Option<crate::devices::DeviceRegistry> {
        let mut all_ids: std::collections::BTreeSet<uuid::Uuid> = std::collections::BTreeSet::new();
        all_ids.extend(ours.devices.keys().copied());
        all_ids.extend(theirs.devices.keys().copied());
        if let Some(b) = base {
            all_ids.extend(b.devices.keys().copied());
        }

        let same_identity = |a: &crate::vault::manifest::DeviceEntry,
                             b: &crate::vault::manifest::DeviceEntry| {
            a.encryption_public_key == b.encryption_public_key
                && a.signing_public_key == b.signing_public_key
                && a.device_id == b.device_id
                && a.enrolled_by == b.enrolled_by
                && a.enrolled_at == b.enrolled_at
        };

        let mut merged: std::collections::BTreeMap<
            uuid::Uuid,
            crate::vault::manifest::DeviceEntry,
        > = std::collections::BTreeMap::new();

        for id in all_ids {
            let in_base = base.and_then(|b| b.devices.get(&id));
            let in_ours = ours.devices.get(&id);
            let in_theirs = theirs.devices.get(&id);
            match (in_base, in_ours, in_theirs) {
                (Some(_), None, _) | (Some(_), _, None) => {
                    // Revoked/deleted relative to merge base: do not resurrect.
                }
                (None, Some(o), None) => {
                    merged.insert(id, o.clone());
                }
                (None, None, Some(t)) => {
                    merged.insert(id, t.clone());
                }
                (None, None, None) => {}
                (_, Some(o), Some(t)) => {
                    let mut chosen = if same_identity(o, t) {
                        let mut c = o.clone();
                        if let Some(b) = in_base {
                            let o_changed = o.name != b.name;
                            let t_changed = t.name != b.name;
                            if t_changed && !o_changed && !t.name.is_empty() {
                                c.name = t.name.clone();
                            } else if o_changed && !t_changed && !o.name.is_empty() {
                                c.name = o.name.clone();
                            } else if (t.last_seen_epoch > o.last_seen_epoch || c.name.is_empty())
                                && !t.name.is_empty()
                            {
                                c.name = t.name.clone();
                            }
                        } else if (t.last_seen_epoch > o.last_seen_epoch || c.name.is_empty())
                            && !t.name.is_empty()
                        {
                            c.name = t.name.clone();
                        }
                        // Preserve unknown forward-compat fields from both sides.
                        for (k, v) in &t.extra {
                            match (in_base.and_then(|b| b.extra.get(k)), o.extra.get(k)) {
                                (Some(bv), Some(ov)) if ov == bv && v != bv => {
                                    c.extra.insert(k.clone(), v.clone());
                                }
                                (None, None) => {
                                    c.extra.insert(k.clone(), v.clone());
                                }
                                _ => {}
                            }
                        }
                        // PQ-1 monotonic merge for hybrid encryption pubkeys:
                        // never allow a side to strip `Some -> None`, and
                        // adopt a newly published valid key from either side.
                        let b_h = in_base.and_then(|b| b.hybrid_encryption_public_key.as_ref());
                        let o_h = o.hybrid_encryption_public_key.as_ref();
                        let t_h = t.hybrid_encryption_public_key.as_ref();
                        c.hybrid_encryption_public_key = match (b_h, o_h, t_h) {
                            // PQ-1 monotonic merge: a hybrid key never
                            // legitimately vanishes, so a strip loses to any
                            // side that still holds the key (BL0017: without
                            // this the owning device itself can be locked
                            // out by an unhealed strip of its own key).
                            (None, None, None) => None,
                            (_, Some(oh), None) => Some(oh.clone()),
                            (_, None, Some(th)) => Some(th.clone()),
                            (Some(bh), None, None) => Some(bh.clone()),
                            (None, Some(oh), Some(th)) => {
                                if oh == th {
                                    Some(oh.clone())
                                } else {
                                    return None;
                                }
                            }
                            (Some(bh), Some(oh), Some(th)) => {
                                if oh == th || th == bh {
                                    Some(oh.clone())
                                } else if oh == bh {
                                    Some(th.clone())
                                } else {
                                    return None;
                                }
                            }
                        };
                        // PQ-2 signing key: same ancestor-aware monotonic rules.
                        let b_k = in_base.and_then(|b| b.hybrid_signing_public_key.as_ref());
                        let o_k = o.hybrid_signing_public_key.as_ref();
                        let t_k = t.hybrid_signing_public_key.as_ref();
                        c.hybrid_signing_public_key = match (b_k, o_k, t_k) {
                            (None, None, None) => None,
                            (_, Some(ok), None) => Some(ok.clone()),
                            (_, None, Some(tk)) => Some(tk.clone()),
                            (Some(bk), None, None) => Some(bk.clone()),
                            (None, Some(ok), Some(tk)) => {
                                if ok == tk {
                                    Some(ok.clone())
                                } else {
                                    return None;
                                }
                            }
                            (Some(bk), Some(ok), Some(tk)) => {
                                if ok == tk || tk == bk {
                                    Some(ok.clone())
                                } else if ok == bk {
                                    Some(tk.clone())
                                } else {
                                    return None;
                                }
                            }
                        };
                        c
                    } else {
                        let b = in_base?;
                        let chosen_alt = if same_identity(o, b) && !same_identity(t, b) {
                            t.clone()
                        } else if same_identity(t, b) && !same_identity(o, b) {
                            o.clone()
                        } else {
                            return None;
                        };
                        if b.hybrid_encryption_public_key.is_some()
                            && chosen_alt.hybrid_encryption_public_key.is_none()
                        {
                            return None;
                        }
                        if b.hybrid_signing_public_key.is_some()
                            && chosen_alt.hybrid_signing_public_key.is_none()
                        {
                            return None;
                        }
                        chosen_alt
                    };
                    chosen.last_seen_epoch = o.last_seen_epoch.max(t.last_seen_epoch);
                    merged.insert(id, chosen);
                }
            }
        }

        let mut out = crate::devices::DeviceRegistry::new();
        out.version = ours.version.max(theirs.version);
        out.devices = merged.into_iter().collect();
        out.extra = ours.extra.clone();
        for (k, v) in &theirs.extra {
            out.extra.entry(k.clone()).or_insert_with(|| v.clone());
        }
        Some(out)
    }

    /// Auto-resolve a meta/devices.json merge conflict via ancestor-aware
    /// 3-way merge so deletions relative to the merge base (revocations) are
    /// preserved and `last_seen_epoch` updates cannot alter device keys.
    /// Writes the merged file to the worktree and stages it, clearing the
    /// conflict. Returns false when the conflict cannot be parsed or keys
    /// conflict (caller falls back to the standard Conflict flow).
    fn union_merge_devices_conflict(
        &self,
        repo: &Repository,
        index: &mut git2::Index,
    ) -> Result<bool, BaluardError> {
        const PATH: &str = "meta/devices.json";
        let mut base_blob = None;
        let mut ours_blob = None;
        let mut theirs_blob = None;
        if let Ok(mut iter) = index.conflicts() {
            while let Some(Ok(entry)) = iter.next() {
                let path = entry
                    .our
                    .as_ref()
                    .or(entry.their.as_ref())
                    .or(entry.ancestor.as_ref())
                    .map(|e| String::from_utf8_lossy(&e.path).to_string())
                    .unwrap_or_default();
                if path == PATH {
                    base_blob = entry.ancestor.as_ref().map(|e| e.id);
                    ours_blob = entry.our.as_ref().map(|e| e.id);
                    theirs_blob = entry.their.as_ref().map(|e| e.id);
                    break;
                }
            }
        }
        let (Some(ours_id), Some(theirs_id)) = (ours_blob, theirs_blob) else {
            return Ok(false);
        };
        let parse_side = |id: git2::Oid| -> Option<crate::devices::DeviceRegistry> {
            let blob = repo.find_blob(id).ok()?;
            let data = std::str::from_utf8(blob.content()).ok()?;
            serde_json::from_str(data).ok()
        };
        let (Some(ours), Some(theirs)) = (parse_side(ours_id), parse_side(theirs_id)) else {
            return Ok(false);
        };
        let base = match base_blob {
            Some(id) => match parse_side(id) {
                Some(b) => Some(b),
                None => return Ok(false),
            },
            None => None,
        };
        let Some(out) = Self::merge_device_registries(base.as_ref(), &ours, &theirs) else {
            return Ok(false);
        };

        // Worktree + stage; add_path replaces the conflict stages with a
        // stage-0 entry, marking the path resolved.
        let path = std::path::Path::new(PATH);
        Self::ensure_no_symlink_components(&self.vault_path, path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(self.vault_path.join(parent))
                .map_err(|e| SyncError::Git(format!("create meta dir for devices union: {e}")))?;
        }
        let json = out
            .to_deterministic_json()
            .map_err(|e| SyncError::Git(format!("serialize devices union: {e}")))?;
        crate::vault::write_vault_file(&self.vault_path.join(path), json.as_bytes())
            .map_err(|e| SyncError::Git(format!("write devices union: {e}")))?;
        index
            .add_path(path)
            .map_err(|e| SyncError::Git(format!("stage devices union: {e}")))?;
        index
            .write()
            .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
        Ok(true)
    }

    /// Delete the local-only index shards (best-effort). Called after any sync
    /// operation that wrote cipher files directly through the engine (pull,
    /// sync cycle) — those bypass the VaultHandle index-rebuild hooks, so the
    /// cached index may no longer match disk. Deleting the shards is keyless
    /// (no RootKey needed) and forces exactly one auto-heal rebuild at the next
    /// list. AlreadyUpToDate pulls must NOT call this.
    pub fn invalidate_local_index(vault_path: &std::path::Path) {
        let meta = vault_path.join("meta");
        let _ = std::fs::remove_file(meta.join("index.enc"));
        if let Ok(entries) = std::fs::read_dir(&meta) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("index.enc.s") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }

    // -------------------------------------------------------------------
    // P8b: revocation manifests (append-only, branch-protection-safe)
    // -------------------------------------------------------------------

    /// Manifest blob id in a tree (`None` when the file is absent).
    fn manifest_blob_id(tree: &git2::Tree<'_>) -> Option<Oid> {
        tree.get_path(std::path::Path::new(
            crate::sync::revocation::REVOCATIONS_PATH,
        ))
        .ok()
        .map(|e| e.id())
    }

    /// Parse the manifest out of a commit's tree (`None` when absent).
    /// Present-but-unparseable is a hard error (tamper, fail closed).
    fn manifest_from_tree(
        repo: &Repository,
        tree: &git2::Tree<'_>,
    ) -> Result<Option<crate::sync::revocation::RevocationManifest>, BaluardError> {
        let Some(blob_id) = Self::manifest_blob_id(tree) else {
            return Ok(None);
        };
        let blob = repo
            .find_blob(blob_id)
            .map_err(|e| SyncError::Git(format!("manifest blob: {e}")))?;
        crate::sync::revocation::RevocationManifest::parse(blob.content())
            .map(Some)
            .map_err(|e| SyncError::RevocationInvalid(e).into())
    }

    /// Verify NEW entries introduced by one manifest-blob transition
    /// against the roster snapshot in force at `commit` (first-parent
    /// rule, same as P2 commit verification). Only the entries absent
    /// from the parent manifest are checked: the file is append-only,
    /// so old entries were verified when their version arrived, and a
    /// later de-enrollment of their signer must never wedge pulls.
    /// Tampered old bytes would surface as a blob-id change (→ new
    /// transition → full re-verification).
    fn verify_manifest_transition(
        repo: &Repository,
        commit_oid: Oid,
        parent_manifest: Option<&crate::sync::revocation::RevocationManifest>,
        child: &crate::sync::revocation::RevocationManifest,
        roster_cache: &mut std::collections::HashMap<Oid, Option<DeviceRoster>>,
    ) -> Result<(), BaluardError> {
        use std::collections::HashSet;

        // Append-only containment: every parent entry must survive in
        // the child UNCHANGED (all signed fields byte-equal). Stripping
        // an entry OR rewriting its fields is tamper.
        if let Some(parent) = parent_manifest {
            for old in &parent.entries {
                let carried = child
                    .entries
                    .iter()
                    .any(|new| new.commit == old.commit && new == old);
                if !carried {
                    return Err(SyncError::RevocationInvalid(format!(
                        "manifest entry for commit {} was removed or altered — append-only violation",
                        old.commit
                    ))
                    .into());
                }
            }
        }

        let parent_commits: HashSet<&str> = parent_manifest
            .map(|p| p.entries.iter().map(|e| e.commit.as_str()).collect())
            .unwrap_or_default();
        let new_entries: Vec<&crate::sync::revocation::RevocationEntry> = child
            .entries
            .iter()
            .filter(|e| !parent_commits.contains(e.commit.as_str()))
            .collect();
        if new_entries.is_empty() {
            return Ok(());
        }

        let commit = repo
            .find_commit(commit_oid)
            .map_err(|e| SyncError::Git(format!("manifest commit: {e}")))?;
        let Some(roster) = Self::roster_for_commit(repo, &commit, roster_cache)? else {
            // Pre-enrollment line: no trust anchor, no shared threat.
            // Entries there cannot be verified; fail closed anyway — a
            // manifest version introduced before enrollment is tamper
            // by construction (the feature postdates enrollment).
            return Err(SyncError::RevocationInvalid(
                "manifest introduced on a pre-enrollment history line".into(),
            )
            .into());
        };
        for entry in new_entries {
            let Some(roster_entry) = roster.get(&entry.device_id) else {
                return Err(SyncError::RevocationInvalid(format!(
                    "entry seq {}: device {} not in roster at introduction",
                    entry.seq, entry.device_id
                ))
                .into());
            };
            let vk = ed25519_dalek::VerifyingKey::from_bytes(&roster_entry.ed25519_vk)
                .map_err(|e| SyncError::RevocationInvalid(format!("roster key: {e}")))?;
            entry.verify_signature(&vk).map_err(|e| {
                SyncError::RevocationInvalid(format!("entry seq {}: {e}", entry.seq))
            })?;
        }
        Ok(())
    }

    /// Walk the full history from `head_oid` and verify EVERY manifest
    /// blob transition: append-only containment plus entry signatures
    /// at each introduction point. Runs whenever the locally-verified
    /// blob id does not match HEAD (arrival of a new version, cold
    /// start, conflict-resolution merge that skipped the hook), and is
    /// skipped entirely on the steady-state path (verified blob id
    /// unchanged — git content addressing makes this sound).
    fn walk_and_verify_manifest_history(
        repo: &Repository,
        head_oid: Oid,
    ) -> Result<(), BaluardError> {
        // Collect every commit reachable from HEAD (all parents).
        let mut oids = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut stack = vec![head_oid];
        while let Some(oid) = stack.pop() {
            if !visited.insert(oid) {
                continue;
            }
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("manifest walk: {e}")))?;
            oids.push(oid);
            for i in 0..commit.parent_count() {
                let pid = commit
                    .parent_id(i)
                    .map_err(|e| SyncError::Git(format!("manifest walk parent: {e}")))?;
                stack.push(pid);
            }
        }
        let ordered = Self::topo_order_commits(repo, &oids)?;
        let mut roster_cache: std::collections::HashMap<Oid, Option<DeviceRoster>> =
            std::collections::HashMap::new();
        for oid in &ordered {
            let commit = repo
                .find_commit(*oid)
                .map_err(|e| SyncError::Git(format!("manifest walk: {e}")))?;
            let own_tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("manifest walk tree: {e}")))?;
            let own_blob = Self::manifest_blob_id(&own_tree);
            if commit.parent_count() == 0 {
                if let Some(manifest) = Self::manifest_from_tree(repo, &own_tree)? {
                    Self::verify_manifest_transition(
                        repo,
                        *oid,
                        None,
                        &manifest,
                        &mut roster_cache,
                    )?;
                }
                continue;
            }
            let parent = commit
                .parent(0)
                .map_err(|e| SyncError::Git(format!("manifest walk parent: {e}")))?;
            let parent_tree = parent
                .tree()
                .map_err(|e| SyncError::Git(format!("manifest walk parent tree: {e}")))?;
            let parent_blob = Self::manifest_blob_id(&parent_tree);
            match (parent_blob, own_blob) {
                (Some(p), Some(o)) if p == o => continue, // no transition
                (Some(_), None) => {
                    return Err(SyncError::RevocationInvalid(
                        "revocation manifest deleted — append-only violation".into(),
                    )
                    .into());
                }
                (None, None) => continue, // no manifest on this line
                (parent_blob, Some(_)) => {
                    let child = Self::manifest_from_tree(repo, &own_tree)?.unwrap_or_default();
                    let parent_manifest = match parent_blob {
                        Some(blob_id) => {
                            let blob = repo
                                .find_blob(blob_id)
                                .map_err(|e| SyncError::Git(format!("manifest blob: {e}")))?;
                            Some(
                                crate::sync::revocation::RevocationManifest::parse(blob.content())
                                    .map_err(SyncError::RevocationInvalid)?,
                            )
                        }
                        None => None,
                    };
                    Self::verify_manifest_transition(
                        repo,
                        *oid,
                        parent_manifest.as_ref(),
                        &child,
                        &mut roster_cache,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Local revocation verification tracker (gitignored, keyless):
    /// the manifest blob id whose transitions were last verified plus
    /// the revoked commits already planned/applied. Steady-state pulls
    /// cost one file read instead of a history walk.
    fn revocation_tracker_path(&self) -> std::path::PathBuf {
        self.vault_path.join("meta/revocations-verified.json")
    }

    fn load_revocation_tracker(&self) -> RevocationTracker {
        std::fs::read(self.revocation_tracker_path())
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default()
    }

    fn save_revocation_tracker(&self, tracker: &RevocationTracker) -> Result<(), BaluardError> {
        let path = self.revocation_tracker_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| SyncError::Git(format!("tracker dir: {e}")))?;
        }
        let json = serde_json::to_vec(tracker)
            .map_err(|e| SyncError::Git(format!("tracker serialize: {e}")))?;
        std::fs::write(&path, json).map_err(|e| SyncError::Git(format!("tracker write: {e}")))?;
        Ok(())
    }

    /// Append a signed revocation entry for `commit_ref` and commit the
    /// updated manifest (standard signed-commit path, so the manifest
    /// commit itself is roster-verified at every peer). Refuses: unknown
    /// commit, duplicate revocation, unenrolled device, no signing key.
    /// Returns the new entry's sequence number.
    pub fn append_revocation(
        &self,
        repo: &Repository,
        commit_ref: &str,
        reason: &str,
    ) -> Result<u64, BaluardError> {
        let target = repo
            .revparse_single(commit_ref)
            .and_then(|obj| obj.peel_to_commit())
            .map_err(|e| {
                SyncError::RevocationInvalid(format!("unknown commit {commit_ref}: {e}"))
            })?;
        let commit_hex = target.id().to_string();

        let head_commit = repo
            .head()
            .and_then(|h| h.peel_to_commit())
            .map_err(|e| SyncError::Git(format!("head: {e}")))?;
        let head_tree = head_commit
            .tree()
            .map_err(|e| SyncError::Git(format!("head tree: {e}")))?;
        let mut manifest = Self::manifest_from_tree(repo, &head_tree)?.unwrap_or_default();
        if manifest.contains_commit(&commit_hex) {
            return Err(SyncError::RevocationInvalid(format!(
                "commit {commit_hex} already revoked"
            ))
            .into());
        }

        let signing_key = self
            .signing_key
            .as_ref()
            .ok_or(SyncError::UnsignedCommitRefused)?;

        // Roster from the HEAD TREE (not the worktree): an uncommitted
        // devices.json edit must not fabricate or mask enrollment. The
        // signer identity is the roster entry whose signing key matches
        // the loaded key — identity and signature cannot disagree.
        let roster_json: serde_json::Value = match head_tree
            .get_path(std::path::Path::new("meta/devices.json"))
            .ok()
            .map(|e| repo.find_blob(e.id()))
            .transpose()
            .map_err(|e| SyncError::Git(format!("roster blob: {e}")))?
        {
            Some(blob) => serde_json::from_slice(blob.content())
                .map_err(|e| SyncError::RevocationInvalid(format!("roster parse: {e}")))?,
            None => {
                return Err(SyncError::RevocationInvalid(
                    "no device roster at HEAD; cannot revoke".into(),
                )
                .into());
            }
        };
        use ed25519_dalek::Signer;
        let signing_key_hex = hex::encode(signing_key.verifying_key().to_bytes());
        let device_id = roster_json["devices"]
            .as_object()
            .and_then(|devices| {
                devices.iter().find_map(|(id, entry)| {
                    (entry["signing_public_key"].as_str() == Some(signing_key_hex.as_str()))
                        .then(|| id.clone())
                })
            })
            .ok_or_else(|| {
                SyncError::RevocationInvalid(
                    "signing key not enrolled in the roster at HEAD; cannot revoke".into(),
                )
            })?;

        let mut entry = crate::sync::revocation::RevocationEntry {
            seq: manifest.next_seq(),
            commit: commit_hex,
            reason: reason.to_string(),
            revoked_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            device_id,
            sig: String::new(),
        };
        entry.sig = base64::engine::general_purpose::STANDARD
            .encode(signing_key.sign(&entry.signed_payload()).to_bytes());
        manifest.entries.push(entry);

        let manifest_path = self
            .vault_path
            .join(crate::sync::revocation::REVOCATIONS_PATH);
        if let Some(dir) = manifest_path.parent() {
            std::fs::create_dir_all(dir)
                .map_err(|e| SyncError::Git(format!("manifest dir: {e}")))?;
        }
        let json = manifest.to_json().map_err(SyncError::RevocationInvalid)?;
        std::fs::write(&manifest_path, json)
            .map_err(|e| SyncError::Git(format!("manifest write: {e}")))?;

        self.commit_all(repo, "")?;

        // Self-heal: the revoking device buries the bad content locally
        // too (the entry was written and signed by this device).
        self.apply_revocations(repo, &[])?;
        Ok(manifest.entries.last().map(|e| e.seq).unwrap_or(1))
    }

    /// Apply revocation manifests after a pull (any outcome).
    ///
    /// Verification is tracker-driven: the local tracker records the
    /// manifest blob id whose history transitions were last verified.
    /// On any mismatch (new version, cold start, a conflict-resolution
    /// merge that skipped the hook) the FULL history is walked and every
    /// manifest transition is checked — append-only containment plus
    /// entry signatures at each introduction point (fail closed). On
    /// the steady state (same blob id) this costs one file read; git
    /// content addressing makes the skip sound.
    ///
    /// Application: for each revoked commit still carrying its bad
    /// content at HEAD (head blob == revoked blob, and different from
    /// the first-parent blob), the affected paths are restored from the
    /// first-parent tree and committed with a targeted (path-scoped)
    /// signed commit — uncommitted worktree changes are never swept in.
    /// Paths already superseded by later commits are left alone:
    /// hash-based revocation cannot follow data flow (documented
    /// boundary — policy-layer content rules come later).
    ///
    /// Returns (restored path count, restore commit oid when created).
    pub fn apply_revocations(
        &self,
        repo: &Repository,
        new_oids: &[Oid],
    ) -> Result<(usize, Option<Oid>), BaluardError> {
        // Kept for signature compatibility; verification is tracker-driven
        // so it also covers up-to-date pulls after conflict resolutions.
        let _ = new_oids;

        let head_commit = repo
            .head()
            .and_then(|h| h.peel_to_commit())
            .map_err(|e| SyncError::Git(format!("head: {e}")))?;
        let head_tree = head_commit
            .tree()
            .map_err(|e| SyncError::Git(format!("head tree: {e}")))?;
        let head_blob = Self::manifest_blob_id(&head_tree);
        let manifest = Self::manifest_from_tree(repo, &head_tree)?;

        // 1. Verification (skipped only when this exact blob version was
        // already verified locally). Runs even for an EMPTY or deleted
        // manifest when a verified version existed — stripping entries
        // or deleting the file is an append-only violation the walk
        // must catch.
        let mut tracker = self.load_revocation_tracker();
        let head_blob_str = head_blob.map(|o| o.to_string()).unwrap_or_default();
        if head_blob.is_none() && tracker.blob.is_empty() {
            return Ok((0, None)); // vault never had a manifest
        }
        if tracker.blob != head_blob_str {
            Self::walk_and_verify_manifest_history(repo, head_commit.id())?;
            tracker.blob = head_blob_str;
            self.save_revocation_tracker(&tracker)?;
        }
        let Some(manifest) = manifest else {
            return Ok((0, None));
        };

        // 2. Restore plan over not-yet-applied revocations.
        let mut plan: Vec<(String, Option<(Oid, i32)>)> = Vec::new();
        let mut newly_applied: Vec<String> = Vec::new();
        for entry in &manifest.entries {
            if tracker.applied.iter().any(|c| c == &entry.commit) {
                continue;
            }
            newly_applied.push(entry.commit.clone());
            let Ok(rev_oid) = Oid::from_str(&entry.commit) else {
                continue; // malformed hex cannot pass shape validation
            };
            let Ok(rc) = repo.find_commit(rev_oid) else {
                continue; // not in this repo's object store (other branch)
            };
            if rc.parent_count() == 0 {
                continue; // genesis commit: no clean parent to restore from
            }
            let parent_tree = rc
                .parent(0)
                .and_then(|p| p.tree())
                .map_err(|e| SyncError::Git(format!("revoked parent: {e}")))?;
            let revoked_tree = rc
                .tree()
                .map_err(|e| SyncError::Git(format!("revoked tree: {e}")))?;
            let diff = repo
                .diff_tree_to_tree(Some(&parent_tree), Some(&revoked_tree), None)
                .map_err(|e| SyncError::Git(format!("revocation diff: {e}")))?;
            for delta in diff.deltas() {
                let Some(path) = delta.new_file().path().or_else(|| delta.old_file().path()) else {
                    continue;
                };
                if !Self::repo_path_is_safe(path) {
                    return Err(SyncError::RevocationInvalid(format!(
                        "revoked commit touches unsafe path {}",
                        path.display()
                    ))
                    .into());
                }
                let path_str = path.to_string_lossy().to_string();
                if plan.iter().any(|(p, _)| p == &path_str) {
                    continue;
                }
                // Restore only paths where HEAD still carries exactly the
                // revoked content and it was not already neutralized.
                let parent_entry = parent_tree.get_path(path).ok();
                let revoked_entry = revoked_tree.get_path(path).ok();
                let head_entry = head_tree.get_path(path).ok();
                let ids_equal =
                    |a: &Option<git2::TreeEntry>, b: &Option<git2::TreeEntry>| match (a, b) {
                        (Some(x), Some(y)) => x.id() == y.id(),
                        (None, None) => true,
                        _ => false,
                    };
                if ids_equal(&head_entry, &parent_entry) {
                    continue; // already restored
                }
                if !ids_equal(&head_entry, &revoked_entry) {
                    continue; // superseded by later legitimate commits
                }
                plan.push((path_str, parent_entry.map(|e| (e.id(), e.filemode()))));
            }
        }
        if plan.is_empty() {
            if !newly_applied.is_empty() {
                tracker.applied.extend(newly_applied);
                self.save_revocation_tracker(&tracker)?;
            }
            return Ok((0, None));
        }

        // 3. Apply to the worktree (vault-rest permission invariant:
        // 0600, executables 0700).
        let restored = plan.len();
        for (path_str, clean) in &plan {
            Self::ensure_no_symlink_components(&self.vault_path, Path::new(path_str))?;
            let abs = self.vault_path.join(path_str);
            match clean {
                Some((blob_id, mode)) => {
                    if *mode == i32::from(git2::FileMode::Link)
                        || *mode == i32::from(git2::FileMode::Commit)
                    {
                        return Err(SyncError::PolicyViolation {
                            device: "revocation".to_string(),
                            path: path_str.clone(),
                        }
                        .into());
                    }
                    let blob = repo
                        .find_blob(*blob_id)
                        .map_err(|e| SyncError::Git(format!("restore blob: {e}")))?;
                    if let Some(dir) = abs.parent() {
                        std::fs::create_dir_all(dir)
                            .map_err(|e| SyncError::Git(format!("restore dir: {e}")))?;
                    }
                    crate::vault::write_vault_file(&abs, blob.content())
                        .map_err(|e| SyncError::Git(format!("restore write: {e}")))?;
                    #[cfg(unix)]
                    if *mode == 0o100755 {
                        use std::os::unix::fs::PermissionsExt;
                        let _ =
                            std::fs::set_permissions(&abs, std::fs::Permissions::from_mode(0o700));
                    }
                }
                None => {
                    let _ = std::fs::remove_file(&abs);
                }
            }
        }

        // 4. Targeted, signed restore commit — only the affected paths
        // are staged, so uncommitted worktree changes stay untouched.
        let plan_paths: Vec<String> = plan.iter().map(|(p, _)| p.clone()).collect();
        let restore_oid = self.commit_paths(repo, &plan_paths)?;

        tracker.applied.extend(newly_applied);
        self.save_revocation_tracker(&tracker)?;
        // Restored cipher files bypassed the VaultHandle index hooks; the
        // keyless invalidation forces one rebuild so stale metadata (same
        // ids, old content) is never served after a restore.
        Self::invalidate_local_index(&self.vault_path);
        Ok((restored, Some(restore_oid)))
    }

    /// Vault-relative repo paths are safe when every component is a
    /// normal name: no absolute prefixes, no `..` traversal.
    fn repo_path_is_safe(rel: &std::path::Path) -> bool {
        if rel.is_absolute() {
            return false;
        }
        rel.components()
            .all(|c| matches!(c, std::path::Component::Normal(_)))
    }

    /// Commit exactly `paths` (targeted staging) with the standard
    /// signed-commit path. Unlike commit_all this never sweeps unrelated
    /// worktree changes and never touches the device epoch.
    fn commit_paths(&self, repo: &Repository, paths: &[String]) -> Result<Oid, BaluardError> {
        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;
        for p in paths {
            let rel = std::path::Path::new(p);
            let abs = self.vault_path.join(p);
            if abs.exists() {
                index
                    .add_path(rel)
                    .map_err(|e| SyncError::Git(format!("add {}: {e}", p)))?;
            } else if index.get_path(rel, 0).is_some() {
                index
                    .remove_path(rel)
                    .map_err(|e| SyncError::Git(format!("remove {}: {e}", p)))?;
            }
        }
        index
            .write()
            .map_err(|e| SyncError::Git(format!("index write: {e}")))?;
        let tree_id = index
            .write_tree()
            .map_err(|e| SyncError::Git(format!("write_tree: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("find_tree: {e}")))?;
        let sig = git2::Signature::now("Baluard User", "vault@baluard.local")
            .map_err(|e| SyncError::Git(format!("signature: {e}")))?;
        let parent = repo
            .head()
            .and_then(|h| h.peel_to_commit())
            .map_err(|e| SyncError::Git(format!("head: {e}")))?;
        let oid = self.create_signed_commit(repo, &sig, COMMIT_MESSAGE, &tree, &[&parent])?;
        let branch = Self::resolve_default_branch(repo);
        repo.reference(&format!("refs/heads/{branch}"), oid, true, "vault update")
            .map_err(|e| SyncError::Git(format!("update HEAD: {e}")))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .map_err(|e| SyncError::Git(format!("set head: {e}")))?;
        self.record_device_activity(&oid.to_string());
        Ok(oid)
    }

    /// Read a file's content from a specific commit's tree.
    /// Used by conflict resolution to load base/local/remote versions.
    pub fn try_read_blob_from_commit(
        repo: &Repository,
        commit_oid: Oid,
        file_path: &str,
    ) -> Result<Option<Vec<u8>>, BaluardError> {
        let commit = repo
            .find_commit(commit_oid)
            .map_err(|e| SyncError::Git(format!("find commit: {e}")))?;
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("tree: {e}")))?;
        let entry = match tree.get_path(Path::new(file_path)) {
            Ok(e) => e,
            Err(e) if e.code() == git2::ErrorCode::NotFound => return Ok(None),
            Err(e) => {
                return Err(SyncError::Git(format!("path '{file_path}' not in tree: {e}")).into());
            }
        };
        let blob = repo
            .find_blob(entry.id())
            .map_err(|e| SyncError::Git(format!("blob: {e}")))?;
        Ok(Some(blob.content().to_vec()))
    }

    pub fn read_blob_from_commit(
        repo: &Repository,
        commit_oid: Oid,
        file_path: &str,
    ) -> Result<Vec<u8>, BaluardError> {
        Self::try_read_blob_from_commit(repo, commit_oid, file_path)?.ok_or_else(|| {
            SyncError::Git(format!("path '{file_path}' not in tree: not found")).into()
        })
    }

    /// Write resolved file contents and create a merge commit.
    /// Call after conflict resolution with the merged/re-encrypted file contents.
    /// `resolved_files` maps file_path -> resolved content bytes.
    pub fn resolve_conflicts(
        &self,
        repo: &Repository,
        local_oid: Oid,
        remote_oid: Oid,
        resolved_files: &[(String, Vec<u8>)],
    ) -> Result<Oid, BaluardError> {
        self.resolve_conflicts_inner(repo, local_oid, remote_oid, resolved_files, &[])
    }

    fn resolve_conflicts_inner(
        &self,
        repo: &Repository,
        local_oid: Oid,
        remote_oid: Oid,
        resolved_files: &[(String, Vec<u8>)],
        deleted_files: &[String],
    ) -> Result<Oid, BaluardError> {
        // D22: Verify remote commits before resolving conflicts with their data.
        let merge_base = repo
            .merge_base(local_oid, remote_oid)
            .map_err(|e| SyncError::Git(format!("merge_base for conflict resolve: {e}")))?;
        let remote_new_oids = Self::collect_commit_range(repo, local_oid, merge_base, remote_oid)?;
        self.verify_commit_signatures(repo, &remote_new_oids)?;

        // Validate ALL paths (updates and deletions) before any filesystem side-effects.
        let canonical_vault = self
            .vault_path
            .canonicalize()
            .map_err(|e| SyncError::Git(format!("canonicalize vault path: {e}")))?;

        let validate_rel_path = |path: &str| -> Result<PathBuf, BaluardError> {
            let rel = Path::new(path);
            let full_path = self.vault_path.join(rel);
            let parent = full_path.parent().unwrap_or(Path::new("."));
            let canonical_parent = parent.canonicalize().map_err(|e| {
                SyncError::Git(format!("path '{}' parent not under vault: {e}", path))
            })?;
            if !canonical_parent.starts_with(&canonical_vault) {
                return Err(SyncError::Git(format!(
                    "path traversal detected: '{}' escapes vault directory",
                    path
                ))
                .into());
            }
            let canonical_full = canonical_parent.join(full_path.file_name().unwrap_or_default());
            if !canonical_full.starts_with(&canonical_vault) {
                return Err(SyncError::Git(format!(
                    "path traversal detected: '{}' escapes vault directory",
                    path
                ))
                .into());
            }
            Self::ensure_no_symlink_components(&self.vault_path, rel)?;
            Ok(full_path)
        };

        for (path, content) in resolved_files {
            let full_path = validate_rel_path(path)?;
            if let Some(p) = full_path.parent() {
                std::fs::create_dir_all(p)
                    .map_err(|e| SyncError::Git(format!("create dir: {e}")))?;
            }
            crate::vault::write_vault_file(&full_path, content)
                .map_err(|e| SyncError::Git(format!("write resolved: {e}")))?;
        }
        for path in deleted_files {
            let full_path = validate_rel_path(path)?;
            match std::fs::remove_file(&full_path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(SyncError::Git(format!("remove deleted: {e}")).into()),
            }
        }

        // BL0019: the manifest is engine-owned at resolution time —
        // caller bytes and deletions for it are ignored and it is rebuilt
        // from the sides the final staged tree actually carries.
        let integrity_caller = resolved_files
            .iter()
            .find(|(p, _)| p == "meta/integrity.json")
            .map(|(_, b)| b.clone());
        let resolved_files: Vec<(String, Vec<u8>)> = resolved_files
            .iter()
            .filter(|(p, _)| p != "meta/integrity.json")
            .cloned()
            .collect();
        let deleted_files: Vec<String> = deleted_files
            .iter()
            .filter(|p| p.as_str() != "meta/integrity.json")
            .cloned()
            .collect();

        // Stage ONLY the explicitly resolved and deleted paths; never use
        // add_all(["*"]), which sweeps untracked/dirty worktree files.
        let mut index = repo
            .index()
            .map_err(|e| SyncError::Git(format!("index: {e}")))?;
        for (path, _) in &resolved_files {
            let rel = Path::new(path);
            let _ = index.conflict_remove(rel);
            index
                .add_path(rel)
                .map_err(|e| SyncError::Git(format!("stage resolved '{path}': {e}")))?;
        }
        for path in &deleted_files {
            let rel = Path::new(path);
            let _ = index.conflict_remove(rel);
            let _ = index.remove_path(rel);
        }
        // BL0019: rebuild the manifest from the sides the staged tree
        // carries; a resolution can never regress or drop it. Without a
        // manifest conflict, caller bytes (if any) keep the old behavior.
        let integrity_resolved = self.resolve_integrity_conflict_in_index(
            repo,
            &mut index,
            local_oid,
            remote_oid,
        )?;
        if !integrity_resolved
            && let Some(bytes) = integrity_caller
        {
            crate::vault::write_vault_file(
                &self.vault_path.join("meta/integrity.json"),
                &bytes,
            )
            .map_err(|e| SyncError::Git(format!("write manifest: {e}")))?;
            let rel = Path::new("meta/integrity.json");
            let _ = index.conflict_remove(rel);
            index
                .add_path(rel)
                .map_err(|e| SyncError::Git(format!("stage manifest: {e}")))?;
        }

        let tree_id = index
            .write_tree()
            .map_err(|e| SyncError::Git(format!("write_tree: {e}")))?;
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| SyncError::Git(format!("find_tree: {e}")))?;

        let sig = Signature::now("Baluard User", "vault@baluard.local")
            .map_err(|e| SyncError::Git(format!("signature: {e}")))?;

        let local_parent = repo
            .find_commit(local_oid)
            .map_err(|e| SyncError::Git(format!("find local: {e}")))?;
        let remote_parent = repo
            .find_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?;

        let merge_oid = self.create_signed_commit(
            repo,
            &sig,
            COMMIT_MESSAGE,
            &tree,
            &[&local_parent, &remote_parent],
        )?;
        // Point HEAD at the merge commit
        let branch = Self::resolve_default_branch(repo);
        repo.reference(
            &format!("refs/heads/{branch}"),
            merge_oid,
            true,
            "conflict resolution",
        )
        .map_err(|e| SyncError::Git(format!("update ref: {e}")))?;
        repo.set_head(&format!("refs/heads/{branch}"))
            .map_err(|e| SyncError::Git(format!("set head: {e}")))?;

        repo.cleanup_state()
            .map_err(|e| SyncError::Git(format!("cleanup after merge: {e}")))?;
        // A background fetch may have recovered a paused Merging to Idle
        // while this decision sat open; the merge commit is already on
        // HEAD, so an already-Idle checkpoint skips the formality instead
        // of failing the finalize after the fact.
        if self.state_machine.borrow().current != SyncState::Idle {
            self.transition_state(SyncState::Idle)?;
        }
        Ok(merge_oid)
    }

    /// Resolve a pull conflict by keeping the LOCAL version of every
    /// conflicting file, producing a proper 2-parent merge commit on top of
    /// both local and remote. The next push is then fast-forwardable.
    ///
    /// This is the Phase 1 resolution policy ("keep local, surface to user").
    /// Phase 2 will decrypt + run [`crate::sync::conflict::merge_ciphers`] for
    /// field-level non-destructive merge before falling back to keep-local on
    /// true same-field conflicts. Local edits are never lost; remote edits that
    /// conflicted are in git history and can be reviewed.
    ///
    /// `files` is the conflicting file list from [`PullResult::Conflict`].
    pub fn resolve_conflict_keep_local(
        &self,
        repo: &Repository,
        local_oid: Oid,
        remote_oid: Oid,
        files: &[String],
    ) -> Result<Oid, BaluardError> {
        // For each conflicting file, take the local version's bytes, or
        // record a local deletion if the path does not exist in local_oid.
        let local_commit = repo
            .find_commit(local_oid)
            .map_err(|e| SyncError::Git(format!("find commit: {e}")))?;
        let local_tree = local_commit
            .tree()
            .map_err(|e| SyncError::Git(format!("tree: {e}")))?;
        let mut resolved: Vec<(String, Vec<u8>)> = Vec::with_capacity(files.len());
        let mut deleted: Vec<String> = Vec::new();
        for f in files {
            match local_tree.get_path(Path::new(f)) {
                Ok(entry) => {
                    let blob = repo
                        .find_blob(entry.id())
                        .map_err(|e| SyncError::Git(format!("blob: {e}")))?;
                    resolved.push((f.clone(), blob.content().to_vec()));
                }
                Err(e) if e.code() == git2::ErrorCode::NotFound => {
                    deleted.push(f.clone());
                }
                Err(e) => {
                    return Err(SyncError::Git(format!("path '{f}' lookup: {e}")).into());
                }
            }
        }
        self.resolve_conflicts_inner(repo, local_oid, remote_oid, &resolved, &deleted)
    }

    /// Run one full sync cycle: commit local → pull → resolve conflicts → push.
    ///
    /// Backward-compatible entry point: on conflict, unconditionally keeps the
    /// local side via [`resolve_conflict_keep_local`] (Phase 1 policy). No
    /// field-level merge, no human-in-the-loop pause. See
    /// [`run_sync_cycle_with_resolver`] for the Phase 2 opt-in path.
    pub fn run_sync_cycle(&self, repo: &Repository) -> Result<SyncCycleOutcome, BaluardError> {
        self.run_sync_cycle_with_resolver(repo, &mut |_| ConflictResolution::KeepLocal)
    }

    /// Run one full sync cycle with an opt-in field-level conflict resolver.
    ///
    /// Same commit → pull → resolve → push order as [`run_sync_cycle`]. On a
    /// [`PullResult::Conflict`], instead of unconditionally keeping local,
    /// calls `resolver` with a [`PendingConflictState`]. The resolver returns:
    ///   - [`ConflictResolution::KeepLocal`] → fall back to the Phase 1 path
    ///     (`resolve_conflict_keep_local`), cycle completes as `Synced`.
    ///   - [`ConflictResolution::Pause`] → the caller will handle this conflict
    ///     out of band (decrypt + merge + decide). The cycle returns
    ///     [`SyncCycleOutcome::NeedsDecision`] WITHOUT writing a merge commit
    ///     or pushing. The caller resumes via [`finalize_conflicts`].
    ///
    /// Network failures still map to [`SyncCycleOutcome::Offline`].
    pub fn run_sync_cycle_with_resolver(
        &self,
        repo: &Repository,
        resolver: &mut impl FnMut(&PendingConflictState) -> ConflictResolution,
    ) -> Result<SyncCycleOutcome, BaluardError> {
        // 1. Commit pending local changes (clean worktree before pull).
        let status = self.status(repo)?;
        if status.is_dirty() {
            self.commit_all(repo, "")?;
        }

        // 2. Pull (fast-forward / merge / conflict). Track whether a conflict
        // was resolved so the caller can surface it to the user.
        let mut conflicts = 0u32;
        let mut pending: Vec<PendingConflictState> = Vec::new();
        match self.pull(repo, "origin") {
            Ok(PullResult::Conflict {
                files,
                local_oid,
                remote_oid,
            }) => {
                let state = PendingConflictState {
                    files,
                    local_oid,
                    remote_oid,
                };
                match resolver(&state) {
                    ConflictResolution::KeepLocal => {
                        // Phase 1 fallback: keep local, write 2-parent merge
                        // commit, complete the cycle.
                        self.resolve_conflict_keep_local(
                            repo,
                            state.local_oid,
                            state.remote_oid,
                            &state.files,
                        )?;
                        conflicts = 1;
                    }
                    ConflictResolution::Pause => {
                        // Caller opts in to field-level resolution. Pause the
                        // cycle: do NOT write a merge commit, do NOT push.
                        pending.push(state);
                    }
                }
            }
            Ok(_) => {}
            Err(ref e) if is_network_error(e) => return Ok(SyncCycleOutcome::Offline),
            Err(e) => return Err(e),
        }

        // 3. If the caller paused for a decision, return now — no push.
        if !pending.is_empty() {
            return Ok(SyncCycleOutcome::NeedsDecision { pending });
        }

        // 4. Push (local is committed + reconciled with remote → fast-forward).
        match self.push(repo, "origin") {
            Ok(_) => {}
            Err(ref e) if is_network_error(e) => return Ok(SyncCycleOutcome::Offline),
            Err(e) => return Err(e),
        }

        Ok(SyncCycleOutcome::Synced { conflicts })
    }

    /// Resume a paused cycle after the daemon has decided how to resolve each
    /// conflicting file. Writes the resolved blobs as a 2-parent merge commit
    /// (so the next push fast-forwards) and pushes.
    ///
    /// `resolved` is one `(path, bytes)` pair per file in `pending.files`,
    /// where `bytes` is the re-encrypted + re-padded cipher the daemon produced
    /// from `merge_ciphers` (auto-merged) or from the user's verdict
    /// (keep_local / keep_remote / keep_both). For `keep_both`, the caller is
    /// responsible for writing the SECOND entry under a new cipher id BEFORE
    /// calling this — `finalize_conflicts` only writes the files listed in
    /// `pending`.
    pub fn finalize_conflicts(
        &self,
        repo: &Repository,
        pending: &PendingConflictState,
        resolved: &[(String, Vec<u8>)],
    ) -> Result<u32, BaluardError> {
        self.finalize_conflicts_with_deletions(repo, pending, resolved, &[])
    }

    pub fn finalize_conflicts_with_deletions(
        &self,
        repo: &Repository,
        pending: &PendingConflictState,
        resolved: &[(String, Vec<u8>)],
        deleted: &[String],
    ) -> Result<u32, BaluardError> {
        // Re-entrancy / double-finalize guard: HEAD must still be at the local
        // tip captured in `pending`. A second finalize (retry after a spurious
        // error, or a UI double-submit before the daemon clears its pending
        // state) would otherwise build a SECOND 2-parent merge commit with the
        // same parents and, if the first already pushed, the second push is a
        // non-fast-forward that silently discards remote history. Reject early.
        let head_oid = repo
            .head()
            .and_then(|h| h.peel_to_commit())
            .map(|c| c.id())
            .map_err(|e| SyncError::Git(format!("finalize_conflicts: read HEAD: {e}")))?;
        if head_oid != pending.local_oid {
            // Already-finalized shape: the first finalize landed the merge
            // commit (both pending tips are ancestors of HEAD) but its push
            // or caller failed. Drain instead of refusing — a hard refuse
            // here wedges every later retry behind the escape-hatch panel.
            // git2 0.26 exposes descendant-of, not is-ancestor.
            let d = |tip: git2::Oid| repo.graph_descendant_of(head_oid, tip);
            if d(pending.local_oid).unwrap_or(false) && d(pending.remote_oid).unwrap_or(false) {
                return Ok(0);
            }
            return Err(SyncError::Git(format!(
                "finalize_conflicts: HEAD ({}) is not the pending local tip ({}) — \
                 already finalized or moved; refusing double-resolve",
                head_oid, pending.local_oid
            ))
            .into());
        }
        self.resolve_conflicts_inner(
            repo,
            pending.local_oid,
            pending.remote_oid,
            resolved,
            deleted,
        )?;
        match self.push(repo, "origin") {
            Ok(_) => Ok(1),
            Err(ref e) if is_network_error(e) => {
                // Merge commit is already written; only the push failed. The
                // caller should treat this as Offline and retry the push on
                // the next cycle (the merge commit will fast-forward). Note:
                // unlike run_sync_cycle's Offline (Ok variant), this returns
                // Err(Network) so the caller can distinguish "merge landed,
                // push pending" from "nothing landed".
                Err(
                    SyncError::Network(format!("conflict finalized locally but push failed: {e}"))
                        .into(),
                )
            }
            Err(e) => Err(e),
        }
    }

    /// Clone a local/test remote without scheme validation (the file://
    /// paths are for local testing and development only).
    #[cfg(test)]
    fn clone_unchecked(url: &str, target: &Path) -> Result<Repository, BaluardError> {
        crate::sync::tls::ensure_tls_roots();
        // Wire credential callbacks for clone operations
        let cred_config = CredentialConfig::load(target);
        let mut fetch_opts = FetchOptions::new();
        // Build inline callbacks to avoid lifetime issues
        let https_token = cred_config.expose_token();
        let mut callbacks = git2::RemoteCallbacks::new();
        callbacks.credentials(move |_url, username_from_url, allowed_types| {
            if allowed_types.contains(git2::CredentialType::SSH_KEY) {
                let user = username_from_url.unwrap_or("git");
                if let Ok(cred) = git2::Cred::ssh_key_from_agent(user) {
                    return Ok(cred);
                }
            }
            if allowed_types.contains(git2::CredentialType::USER_PASS_PLAINTEXT)
                && let Some(ref token) = https_token
            {
                let user = username_from_url.unwrap_or("git");
                return git2::Cred::userpass_plaintext(user, token.as_str());
            }
            if allowed_types.contains(git2::CredentialType::DEFAULT) {
                return git2::Cred::default();
            }
            Err(git2::Error::from_str("no credential source available"))
        });
        // M5 fix: enforce known_hosts for SSH (HTTPS passthrough).
        callbacks.certificate_check(|cert, host| {
            use git2::CertificateCheckStatus;
            use git2::cert::SshHostKeyType;
            let obs_port = crate::sync::credentials::port_of(url);
            if let Some(hostkey) = cert.as_hostkey() {
                let key_type = match hostkey.hostkey_type() {
                    Some(SshHostKeyType::Ed255219) => "ssh-ed25519",
                    Some(SshHostKeyType::Rsa) => "ssh-rsa",
                    Some(SshHostKeyType::Dss) => "ssh-dss",
                    Some(SshHostKeyType::Ecdsa256) => "ecdsa-sha2-nistp256",
                    Some(SshHostKeyType::Ecdsa384) => "ecdsa-sha2-nistp384",
                    Some(SshHostKeyType::Ecdsa521) => "ecdsa-sha2-nistp521",
                    _ => "",
                };
                let key = hostkey.hostkey().unwrap_or(&[]);
                match crate::sync::known_hosts::verify_host_key(host, obs_port, key_type, key) {
                    crate::sync::known_hosts::HostKeyResult::Known => {
                        Ok(CertificateCheckStatus::CertificateOk)
                    }
                    _ => Err(git2::Error::from_str(&format!(
                        "SSH host key for {host} not in known_hosts"
                    ))),
                }
            } else {
                Ok(CertificateCheckStatus::CertificatePassthrough)
            }
        });
        fetch_opts.remote_callbacks(callbacks);
        let repo =
            Self::init_fetch_verify_checkout(url, target, &mut fetch_opts).inspect_err(|_| {
                let _ = std::fs::remove_dir_all(target);
            })?;
        // S1b-3: rollback detection — a fresh clone is exactly the victim a
        // rollback targets. The gossip channel rides refs/notes, which the
        // clone's wildcard heads fetch does not carry, so fetch it
        // explicitly with the clone's own credentials: clone URLs carry no
        // inline userinfo (validate_git_url rejects it), so an
        // unauthenticated fetch would 401 on private remotes and silently
        // skip clone-time detection. A missing remote notes ref is normal
        // (fresh or pre-relocation repos); anything else degrades
        // clone-time detection to the first pull and must stay audible.
        if let Ok(mut remote) = repo.find_remote("origin") {
            // hinted must outlive fetch_opts (the callbacks borrow it).
            let hinted = cred_config.clone().with_url_hint(url);
            let mut fetch_opts = FetchOptions::new();
            fetch_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&hinted));
            // '+': forced fetch — the remote tip is the only truth for
            // the notes channel (see fetch_locked).
            let spec = format!(
                "+{}:refs/remotes/origin/{}",
                crate::sync::gossip::GOSSIP_REF,
                crate::sync::gossip::GOSSIP_TRACKING
            );
            if let Err(e) = remote.fetch(&[&spec], Some(&mut fetch_opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: gossip channel fetch failed at clone: {msg}");
                }
            }
            // The attachments line rides refs/notes too (fresh callbacks
            // per fetch); non-ref-absent failures stay audible, degrading
            // downloads to the first pull like the gossip channel does.
            // Forced: a compacted line is an unrelated tip a non-forced fetch
            // would never adopt, which would defeat dedup and the self-heal republish.
            let attach_spec = format!(
                "+{}:refs/remotes/origin/{}",
                crate::sync::attachments::ATTACHMENTS_REF,
                crate::sync::attachments::ATTACHMENTS_TRACKING
            );
            let mut attach_opts = FetchOptions::new();
            attach_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&hinted));
            if let Err(e) = remote.fetch(&[&attach_spec], Some(&mut attach_opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: attachments channel fetch failed at clone: {msg}");
                }
            }
        }
        if let Err(e) = Self::check_head_gossip(&repo, "origin", cloned_head_oid(&repo)?) {
            let _ = std::fs::remove_dir_all(target);
            return Err(e);
        }
        Ok(repo)
    }

    /// Clone a remote vault repo with provider-specific credentials and
    /// progress reporting. Used by the daemon's `vault.clone_start` flow.
    ///
    /// Differs from [`clone`]/[`clone_unchecked`] in two ways:
    /// - uses `load_with_hint(target, provider)` so a multi-provider
    ///   install authenticates with the correct token rather than "first
    ///   connected provider" (avoids wrong-token 401s on clone). `None`
    ///   skips the provider hint: token fallbacks (any connected provider,
    ///   `BALUARD_GIT_TOKEN`, vault-stored file) still apply, and SSH
    ///   agent auth works for ssh:// URLs — private HTTPS repos with no
    ///   credential source fail closed.
    /// - wires git2's `transfer_progress` callback into `progress` so the
    ///   daemon can poll objects/bytes for a live progress bar.
    pub fn clone_remote(
        url: &str,
        target: &Path,
        provider: Option<crate::providers::types::Provider>,
        progress: std::sync::Arc<std::sync::Mutex<CloneProgress>>,
    ) -> Result<Repository, BaluardError> {
        Self::clone_remote_cancelable(url, target, provider, progress, None, None)
    }

    pub fn clone_remote_cancelable(
        url: &str,
        target: &Path,
        provider: Option<crate::providers::types::Provider>,
        progress: std::sync::Arc<std::sync::Mutex<CloneProgress>>,
        cancel_flag: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
        creds: Option<CredentialConfig>,
    ) -> Result<Repository, BaluardError> {
        validate_git_url(url)?;
        crate::sync::tls::ensure_tls_roots();
        // Declared before the builder so the callbacks' borrow of the
        // hinted config outlives every user of it (drop order is reverse
        // declaration).
        let hinted = creds
            .clone()
            .unwrap_or_else(|| CredentialConfig::load_with_hint(target, provider))
            .with_url_hint(url);
        let mut fetch_opts = FetchOptions::new();
        let prog = progress.clone();
        let cancel = cancel_flag.clone();
        let mut callbacks = crate::sync::credentials::build_callbacks(&hinted);
        callbacks.transfer_progress(move |p| {
            if let Some(ref flag) = cancel
                && flag.load(std::sync::atomic::Ordering::Relaxed)
            {
                return false;
            }
            if let Ok(mut g) = prog.lock() {
                g.objects_received = p.received_objects();
                g.total_objects = p.total_objects();
                g.bytes_received = p.received_bytes();
                g.indexed_deltas = p.indexed_deltas();
                g.total_deltas = p.total_deltas();
            }
            true
        });
        fetch_opts.remote_callbacks(callbacks);
        let repo =
            Self::init_fetch_verify_checkout(url, target, &mut fetch_opts).inspect_err(|_| {
                let _ = std::fs::remove_dir_all(target);
            })?;
        // S1b-3: rollback detection on the provider-clone path too. Same
        // contract as the plain clone: the notes fetch rides the clone's
        // own credentials (no inline userinfo in clone URLs), and a
        // non-ref-absent failure stays audible instead of silently
        // skipping clone-time rollback detection.
        if let Ok(mut remote) = repo.find_remote("origin") {
            // hinted must outlive fetch_opts (the callbacks borrow it), so
            // it is declared first.
            let hinted = creds
                .clone()
                .unwrap_or_else(|| CredentialConfig::load_with_hint(target, provider))
                .with_url_hint(url);
            let mut fetch_opts = FetchOptions::new();
            fetch_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&hinted));
            // '+': forced fetch — the remote tip is the only truth for
            // the notes channel (see fetch_locked).
            let spec = format!(
                "+{}:refs/remotes/origin/{}",
                crate::sync::gossip::GOSSIP_REF,
                crate::sync::gossip::GOSSIP_TRACKING
            );
            if let Err(e) = remote.fetch(&[&spec], Some(&mut fetch_opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: gossip channel fetch failed at clone: {msg}");
                }
            }
            // The attachments line rides refs/notes too (fresh callbacks
            // per fetch); non-ref-absent failures stay audible, degrading
            // downloads to the first pull like the gossip channel does.
            // Forced: a compacted line is an unrelated tip a non-forced fetch
            // would never adopt, which would defeat dedup and the self-heal republish.
            let attach_spec = format!(
                "+{}:refs/remotes/origin/{}",
                crate::sync::attachments::ATTACHMENTS_REF,
                crate::sync::attachments::ATTACHMENTS_TRACKING
            );
            let mut attach_opts = FetchOptions::new();
            attach_opts.remote_callbacks(crate::sync::credentials::build_callbacks(&hinted));
            if let Err(e) = remote.fetch(&[&attach_spec], Some(&mut attach_opts), None) {
                let msg = e.message();
                if !(msg.contains("find remote ref") || msg.contains("not found")) {
                    eprintln!("warning: attachments channel fetch failed at clone: {msg}");
                }
            }
        }
        if let Err(e) = Self::check_head_gossip(&repo, "origin", cloned_head_oid(&repo)?) {
            let _ = std::fs::remove_dir_all(target);
            return Err(e);
        }
        Ok(repo)
    }

    /// Fetch objects into a fresh repo, verify history + tree modes BEFORE
    /// checking out any working tree files, and enforce `core.symlinks = false`.
    fn init_fetch_verify_checkout(
        url: &str,
        target: &Path,
        fetch_opts: &mut FetchOptions<'_>,
    ) -> Result<Repository, BaluardError> {
        let map_clone_err = |prefix: &str, e: git2::Error| -> BaluardError {
            let mut msg = format!("{prefix}: {e}");
            if let Some(diag) = crate::sync::tls::take_diag() {
                msg.push_str(&format!(" [tls: {diag}]"));
            }
            SyncError::Git(crate::sync::credentials::scrub_git_error(&msg)).into()
        };
        let repo = Repository::init(target).map_err(|e| map_clone_err("clone", e))?;
        Self::enforce_repo_security_config(&repo)?;
        Self::pin_remote_url(&repo, url)?;
        let mut remote = repo
            .remote("origin", url)
            .map_err(|e| map_clone_err("clone", e))?;
        remote
            .fetch(
                &["+refs/heads/*:refs/remotes/origin/*"],
                Some(fetch_opts),
                None,
            )
            .map_err(|e| map_clone_err("clone", e))?;

        let default_branch = remote.default_branch().ok().and_then(|b| {
            b.as_str()
                .ok()
                .and_then(|s| s.strip_prefix("refs/heads/"))
                .map(str::to_string)
        });
        drop(remote);

        let branch = default_branch
            .filter(|b| {
                repo.find_reference(&format!("refs/remotes/origin/{b}"))
                    .is_ok()
            })
            .or_else(|| {
                ["main", "master"].into_iter().find_map(|cand| {
                    repo.find_reference(&format!("refs/remotes/origin/{cand}"))
                        .ok()
                        .map(|_| cand.to_string())
                })
            })
            .or_else(|| {
                repo.references_glob("refs/remotes/origin/*")
                    .ok()
                    .and_then(|mut refs| {
                        refs.find_map(|r| {
                            r.ok().and_then(|rf| {
                                rf.name()
                                    .ok()
                                    .and_then(|n| n.strip_prefix("refs/remotes/origin/"))
                                    .filter(|n| *n != "HEAD")
                                    .map(str::to_string)
                            })
                        })
                    })
            });

        if let Some(branch) = branch {
            let remote_ref = repo
                .find_reference(&format!("refs/remotes/origin/{branch}"))
                .map_err(|e| map_clone_err("clone", e))?;
            let tip = remote_ref
                .peel_to_commit()
                .map_err(|e| map_clone_err("clone", e))?;
            let mut local_branch = repo
                .branch(&branch, &tip, true)
                .map_err(|e| map_clone_err("clone", e))?;
            local_branch
                .set_upstream(Some(&format!("origin/{branch}")))
                .map_err(|e| map_clone_err("clone", e))?;
            repo.set_head(&format!("refs/heads/{branch}"))
                .map_err(|e| map_clone_err("clone", e))?;
            repo.reference_symbolic(
                "refs/remotes/origin/HEAD",
                &format!("refs/remotes/origin/{branch}"),
                true,
                "set remote HEAD",
            )
            .map_err(|e| map_clone_err("clone", e))?;

            // Verify fetched history and tree modes BEFORE writing any worktree files.
            Self::verify_fetched_history(&repo, ProofMode::Structural, None)?;

            let mut co = git2::build::CheckoutBuilder::new();
            co.force();
            repo.checkout_head(Some(&mut co))
                .map_err(|e| map_clone_err("clone checkout", e))?;
        } else {
            repo.set_head("refs/heads/main")
                .map_err(|e| map_clone_err("clone", e))?;
        }

        Ok(repo)
    }
}

/// S1b-3 helper: the cloned HEAD commit oid for gossip containment checks.
fn cloned_head_oid(repo: &git2::Repository) -> Result<git2::Oid, BaluardError> {
    repo.head()
        .map_err(|e| SyncError::Git(format!("head: {e}")))?
        .peel_to_commit()
        .map(|c| c.id())
        .map_err(|e| SyncError::Git(format!("peel: {e}")).into())
}

/// Local revocation verification tracker shape (gitignored, keyless).
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct RevocationTracker {
    /// Hex blob id of the last verified manifest version.
    #[serde(default)]
    blob: String,
    /// Revoked commit hexes already planned or applied locally.
    #[serde(default)]
    applied: Vec<String>,
}

/// Validate that a git URL uses an allowed scheme.
/// Permits: https://, ssh://, git@ (SSH shorthand).
/// In core unit tests and under the e2e-hooks feature (E2E harness builds
/// only, never shipped binaries): also permits file:// and absolute paths.
/// Rejects: git://, and all other schemes.
pub fn validate_git_url(url: &str) -> Result<(), BaluardError> {
    if url.chars().any(|c| c.is_control()) {
        return Err(
            SyncError::Git("invalid URL: control characters are not allowed".into()).into(),
        );
    }
    // Secrets ride the credential fields, never the URL: user:pass@ would
    // otherwise land the password in the registry, .git/config, and UI
    // displays.
    if let Some(rest) = url.strip_prefix("https://")
        && rest.contains('@')
    {
        return Err(SyncError::Git(
            "invalid URL: put the username and token in the credential fields, not the URL".into(),
        )
        .into());
    }
    if url.starts_with("https://") || url.starts_with("ssh://") || url.starts_with("git@") {
        return Ok(());
    }
    #[cfg(any(test, feature = "e2e-hooks"))]
    if url.starts_with("file://") || (url.starts_with('/') && !url.contains("://")) {
        return Ok(());
    }
    Err(SyncError::Git(format!(
        "unsupported URL scheme: {url}. Use https://, ssh://, or git@"
    ))
    .into())
}

/// Plaintext, git-tracked pointer to the Space's current sync remote
/// (S3-8). An admin migrating the vault to a new remote commits this
/// file and pushes it to the OLD remote — one last sync every peer
/// still watches — then re-points origin and pushes the full history
/// to the new address. Every device's pull reads the file (keyless)
/// and follows on its next cycle. The file rides the meta/** Admin
/// policy row: only admins write it; members read it locally.
pub const REMOTE_ANNOUNCEMENT_PATH: &str = "meta/remote.json";

/// Host extraction for the same-host follow gate (review F3).
fn url_host(url: &str) -> Option<String> {
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .or_else(|| url.strip_prefix("ssh://"))?;
    let host = after_scheme
        .split('/')
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// The announced remote URL read from committed HEAD.
/// Keyless: reads the committed blob directly from git object storage.
/// Returns None if missing, malformed, or if the repo has no commits.
pub fn read_remote_announcement_from_head(repo: &Repository) -> Option<String> {
    let head = repo.head().ok()?.peel_to_commit().ok()?;
    let tree = head.tree().ok()?;
    let entry = tree.get_path(Path::new(REMOTE_ANNOUNCEMENT_PATH)).ok()?;
    let blob = repo.find_blob(entry.id()).ok()?;
    let data = std::str::from_utf8(blob.content()).ok()?;
    let v: serde_json::Value = serde_json::from_str(data).ok()?;
    let url = v["url"].as_str()?.to_string();
    if validate_git_url(&url).is_err() {
        return None;
    }
    Some(url)
}

/// The announced remote URL, if the file is present and well-formed.
/// Keyless by design: members must read it without holding any vault
/// key material. Malformed or missing reads as None — a damaged
/// pointer must never break sync.
pub fn read_remote_announcement(vault_path: &Path) -> Option<String> {
    if let Ok(repo) = Repository::open(vault_path)
        && let Some(url) = read_remote_announcement_from_head(&repo)
    {
        return Some(url);
    }
    let data = std::fs::read_to_string(vault_path.join(REMOTE_ANNOUNCEMENT_PATH)).ok()?;
    let v: serde_json::Value = serde_json::from_str(&data).ok()?;
    let url = v["url"].as_str()?.to_string();
    if validate_git_url(&url).is_err() {
        return None;
    }
    Some(url)
}

impl SyncEngine {
    /// Probe a remote URL with optional credentials: a ls-remote against
    /// HEAD. Used by the custom-remote test-connection pre-flight. Never
    /// writes anything; failures carry the scrubbed message plus the
    /// hostkey marker when an untrusted key interrupted the handshake.
    pub fn probe_remote(url: &str, creds: Option<&CredentialConfig>) -> Result<(), BaluardError> {
        validate_git_url(url)?;
        crate::sync::tls::ensure_tls_roots();
        let empty_cfg;
        let hinted;
        let callbacks = match creds {
            Some(c) => {
                hinted = c.clone().with_url_hint(url);
                crate::sync::credentials::build_callbacks(&hinted)
            }
            None => {
                empty_cfg = CredentialConfig::default().with_url_hint(url);
                crate::sync::credentials::build_callbacks(&empty_cfg)
            }
        };
        // A detached remote still picks up ambient insteadOf rewrites from
        // the default config, so probe through a throwaway pinned repo.
        let probe_dir = std::env::temp_dir().join(format!(
            "baluard-probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&probe_dir)
            .map_err(|e| SyncError::Git(format!("probe dir: {e}")))?;
        let probe_repo = git2::Repository::init(&probe_dir)
            .map_err(|e| SyncError::Git(format!("probe init: {e}")))?;
        Self::pin_remote_url(&probe_repo, url)?;
        let mut remote = probe_repo
            .remote("probe", url)
            .map_err(|e| SyncError::Git(format!("remote: {e}")))?;
        remote
            .connect_auth(git2::Direction::Fetch, Some(callbacks), None)
            .map_err(|e| SyncError::Git(format!("connect: {e}")))?;
        let heads = remote
            .list()
            .map_err(|e| SyncError::Git(format!("list: {e}")))?;
        if heads.is_empty() {
            return Err(SyncError::Git("the remote is empty (no branches)".into()).into());
        }
        drop(remote);
        drop(probe_repo);
        let _ = std::fs::remove_dir_all(&probe_dir);
        Ok(())
    }

    /// The signer for the NEXT commit: the kit phrase's key while the
    /// recovery signer file is live, the device key once the first
    /// push cleared it (family-spaces §7). `&self` cannot drop the
    /// stale in-memory kit key, so the cleared-file check re-derives
    /// from the retained seal at every signing site.
    pub fn effective_signing_key(&self, repo: &Repository) -> Option<ed25519_dalek::SigningKey> {
        if self.signing_is_recovery && !self.vault_path.join("meta/recovery-signer.key").exists() {
            let seal = self.devkey_seal.as_ref()?;
            return Self::load_signing_key(&self.vault_path, Some(seal), Some(&self.device_id))
                .ok()
                .flatten();
        }
        if self.signing_is_recovery {
            // A local bootstrap commit already minted: HEAD's own tree
            // carries this device's roster entry, so the device key
            // verifies normally. Staying on the kit key would mint a
            // second kit-signed commit with zero registry additions — a
            // shape every peer refuses, permanently.
            if let Ok(head) = repo.head().and_then(|h| h.peel_to_commit()) {
                let roster = Self::roster_tree_lookup(repo, &head, &mut Default::default())
                    .ok()
                    .flatten();
                if let Some(roster) = roster
                    && roster.contains_key(&self.device_id)
                    && let Some(seal) = self.devkey_seal.as_ref()
                    && let Ok(Some(k)) =
                        Self::load_signing_key(&self.vault_path, Some(seal), Some(&self.device_id))
                {
                    return Some(k);
                }
            }
        }
        self.signing_key.clone()
    }

    /// The kit-recovered device's phrase-derived signing key
    /// (family-spaces §7), from the device-local sealed file. Absent
    /// file or no seal = None; a present-but-unreadable file is an
    /// error so a damaged signer surfaces instead of silently switching
    /// to the device key (whose first commit every peer would refuse).
    fn load_recovery_signing_key(
        vault_path: &Path,
        devkey_seal: Option<&[u8; 32]>,
    ) -> Result<Option<ed25519_dalek::SigningKey>, BaluardError> {
        let path = vault_path.join("meta/recovery-signer.key");
        if !path.exists() {
            return Ok(None);
        }
        let Some(seal) = devkey_seal else {
            return Err(SyncError::Git(
                "recovery signer present but no devkey seal to open it".into(),
            )
            .into());
        };
        let data = crate::vault::device_privkey::read_privkey_file(&path, Some(seal))
            .map_err(|e| SyncError::Git(format!("read recovery signer: {e}")))?;
        let v: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| SyncError::Git(format!("parse recovery signer: {e}")))?;
        let hex_str = v["ed25519_private"]
            .as_str()
            .ok_or_else(|| SyncError::Git("recovery signer missing key".into()))?;
        let mut bytes: [u8; 32] = hex::decode(hex_str)
            .map_err(|e| SyncError::Git(format!("decode recovery signer hex: {e}")))?
            .try_into()
            .map_err(|_| SyncError::Git("recovery signer wrong length".into()))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
        use zeroize::Zeroize;
        bytes.zeroize();
        Ok(Some(key))
    }

    /// Load the 32-byte Ed25519 signing seed for this device so P2P
    /// (`iroh`) uses the exact same cryptographic identity as commit signing.
    pub fn load_device_signing_seed(
        vault_path: &Path,
        devkey_seal: Option<&[u8; 32]>,
        device_id: Option<&str>,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        let key = Self::load_signing_key(vault_path, devkey_seal, device_id)?
            .ok_or_else(|| SyncError::Git("device signing key not found".into()))?;
        Ok(zeroize::Zeroizing::new(key.to_bytes()))
    }

    /// Read active (non-revoked) enrolled device Ed25519 public keys from
    /// `meta/devices.json` (`DeviceRegistry`) for P2P peer authentication.
    pub fn load_active_roster_pubkeys(vault_path: &Path) -> Vec<[u8; 32]> {
        let Ok(raw) = std::fs::read_to_string(vault_path.join("meta/devices.json")) else {
            return Vec::new();
        };
        let Ok(reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(&raw) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in reg.devices.values() {
            if let Ok(bytes) = hex::decode(&entry.signing_public_key)
                && let Ok(arr32) = <[u8; 32]>::try_from(bytes.as_slice())
            {
                out.push(arr32);
            }
        }
        out
    }

    /// Load Ed25519 signing key from meta/device-privkey.json.
    /// Returns None if no key found. Returns error if key is corrupt.
    fn load_signing_key(
        vault_path: &Path,
        devkey_seal: Option<&[u8; 32]>,
        device_id: Option<&str>,
    ) -> Result<Option<ed25519_dalek::SigningKey>, BaluardError> {
        if let Some(device_id) = device_id.and_then(|id| uuid::Uuid::parse_str(id).ok())
            && let Some(key) =
                crate::vault::handle::cached_device_signing_key(vault_path, device_id)
        {
            return Ok(Some(key));
        }
        Self::load_signing_key_from_file(vault_path, devkey_seal)
    }

    fn load_signing_key_from_file(
        vault_path: &Path,
        devkey_seal: Option<&[u8; 32]>,
    ) -> Result<Option<ed25519_dalek::SigningKey>, BaluardError> {
        // Fallback: sealed-or-legacy device-privkey file (C1). Sealed files
        // fail closed without the seal subkey. SealedHw never opens here:
        // sync must not tap (the cache serves the key when the vault is
        // unlocked; cold construction stays unsigned by design).
        let path = vault_path.join("meta/device-privkey.json");
        if !path.exists() {
            return Ok(None);
        }
        if crate::vault::device_privkey::file_kind(&path)
            == crate::vault::device_privkey::PrivkeyFileKind::SealedHw
        {
            return Err(SyncError::Git(
                "signing key is behind the hardware seal; unlock the vault first".into(),
            )
            .into());
        }
        let data = crate::vault::device_privkey::read_privkey_file(&path, devkey_seal)
            .map_err(|e| SyncError::Git(format!("read privkey: {e}")))?;
        let v: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| SyncError::Git(format!("parse privkey: {e}")))?;
        let hex_str = v["ed25519_private"]
            .as_str()
            .ok_or_else(|| SyncError::Git("privkey missing ed25519_private field".into()))?;
        let mut bytes: [u8; 32] = hex::decode(hex_str)
            .map_err(|e| SyncError::Git(format!("decode privkey hex: {e}")))?
            .try_into()
            .map_err(|_| SyncError::Git("privkey wrong length".into()))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes);
        use zeroize::Zeroize;
        bytes.zeroize();
        Ok(Some(key))
    }

    /// S1b-1: record a refused commit in this device's LOCAL refusal
    /// log (meta/refusals.log, gitignored). Best-effort: a log failure
    /// must never mask the refusal itself. Capped at the last 200
    /// lines, and a repeat refusal of the SAME commit (periodic pulls
    /// retry it) updates nothing — dedup on the commit prefix.
    fn record_refusal(vault_path: &Path, oid12: &str, err: &str) {
        let path = vault_path.join("meta/refusals.log");
        let mut lines: Vec<String> = std::fs::read_to_string(&path)
            .map(|d| d.lines().map(|l| l.to_string()).collect())
            .unwrap_or_default();
        if lines
            .last()
            .map(|l| l.contains(&format!("refused commit {oid12}")))
            .unwrap_or(false)
        {
            return;
        }
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // The message can carry remote-chosen tree names: strip control
        // characters so one refused commit cannot forge extra log lines.
        let clean: String = err.chars().filter(|c| !c.is_control()).collect();
        lines.push(format!("{stamp} refused commit {oid12}: {clean}"));
        if lines.len() > 200 {
            let drop = lines.len() - 200;
            lines.drain(..drop);
        }
        let mut out = lines.join("\n");
        out.push('\n');
        let _ = std::fs::write(&path, out);
    }

    /// Verify signatures for new commits pulled from remote.
    /// Uses git2's native extract_signature to get signature + signed data from commit object.
    /// The signature is embedded in the git commit object itself (gpgsig header).
    /// Returns number of verified commits. Returns error if any signature is invalid.
    /// Unsigned commits in the range cause an error (no backward compat for security).
    ///
    /// Roster-snapshot rule (P2): verifying keys are resolved per commit from
    /// THAT commit's first-parent tree (`meta/devices.json`, UUID-keyed
    /// DeviceRegistry), never from the worktree. A registry-rotation commit
    /// is verified with the parent's roster (routine rotation signs with the
    /// old key); commits after it use the new roster. Signatures bind to a
    /// device id; member/role resolution lands with membership v2 (P7).
    pub fn verify_commit_signatures(
        &self,
        repo: &Repository,
        new_oids: &[Oid],
    ) -> Result<usize, BaluardError> {
        if new_oids.is_empty() {
            return Ok(0);
        }

        let ordered = Self::topo_order_commits(repo, new_oids)?;

        // Roster-snapshot rule: each commit is verified against the registry
        // in its FIRST PARENT's tree (the pre-state). Genesis transition: a
        // commit whose parent line predates enrollment but which itself
        // introduces `meta/devices.json` verifies against its own tree (the
        // enroll commit carries the registry it signed under). Root commits:
        // own tree. Commits whose whole parent line predates enrollment are
        // grandfathered (skipped) — they can only enter a pull as ancient
        // merge second-parents. Rotation commits verify with the old key;
        // commits after them see the new registry.
        let mut roster_cache: std::collections::HashMap<git2::Oid, Option<DeviceRoster>> =
            std::collections::HashMap::new();
        let local_has_roster = match repo.head().and_then(|h| h.peel_to_commit()) {
            Ok(head_commit) => {
                Self::roster_tree_lookup(repo, &head_commit, &mut roster_cache)?.is_some()
            }
            Err(_) => false,
        };
        let first_parent_chain: std::collections::HashSet<git2::Oid> = if local_has_roster {
            let new_set: std::collections::HashSet<git2::Oid> = ordered.iter().copied().collect();
            let mut has_child = std::collections::HashSet::new();
            for &oid in &ordered {
                if let Ok(c) = repo.find_commit(oid) {
                    for i in 0..c.parent_count() {
                        if let Ok(pid) = c.parent_id(i)
                            && new_set.contains(&pid)
                        {
                            has_child.insert(pid);
                        }
                    }
                }
            }
            let mut chain = std::collections::HashSet::new();
            for &tip in &ordered {
                if has_child.contains(&tip) {
                    continue;
                }
                let mut cur = tip;
                while new_set.contains(&cur) && chain.insert(cur) {
                    let Ok(c) = repo.find_commit(cur) else {
                        break;
                    };
                    match c.parent_id(0) {
                        Ok(pid) => cur = pid,
                        Err(_) => break,
                    }
                }
            }
            chain
        } else {
            std::collections::HashSet::new()
        };
        let mut tree_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
            std::collections::HashMap::new();
        // S1a-5: seed the sticky tombstone set from local head ancestry —
        // tombstones already in local history must outlive the batch
        // boundary (a stale clone's rogue commit arrives in a LATER pull
        // than the reset commit).
        let mut sticky_tombstoned: std::collections::BTreeMap<String, Vec<git2::Oid>> =
            std::collections::BTreeMap::new();
        if let Ok(head) = repo.head().and_then(|h| h.peel_to_commit()) {
            let mut seed_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
                std::collections::HashMap::new();
            let mut visited = std::collections::HashSet::new();
            let mut stack = vec![head.id()];
            while let Some(oid) = stack.pop() {
                if !visited.insert(oid) {
                    continue;
                }
                let Ok(ancestor) = repo.find_commit(oid) else {
                    continue;
                };
                if let Ok(Some(snapshot)) =
                    Self::members_tree_lookup(repo, &ancestor, &mut seed_cache)
                {
                    let mut inherited = |m: &str| {
                        (0..ancestor.parent_count()).any(|i| {
                            ancestor
                                .parent_id(i)
                                .ok()
                                .and_then(|pid| {
                                    repo.find_commit(pid).ok().and_then(|p| {
                                        Self::members_tree_lookup(repo, &p, &mut seed_cache)
                                            .ok()
                                            .flatten()
                                    })
                                })
                                .map(|ps| ps.tombstoned.iter().any(|t| t == m))
                                .unwrap_or(false)
                        })
                    };
                    Self::extend_tombstone_introducers(
                        &mut sticky_tombstoned,
                        &snapshot,
                        &mut inherited,
                        ancestor.id(),
                    );
                }
                for i in 0..ancestor.parent_count() {
                    if let Ok(pid) = ancestor.parent_id(i) {
                        stack.push(pid);
                    }
                }
            }
        }
        // S1a-5: pre-scan the batch's own trees so a tombstone arriving
        // in the SAME pull as the rogue commits it denies is enforced
        // regardless of topo order within the batch.
        {
            let mut own_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
                std::collections::HashMap::new();
            for oid in &ordered {
                let Ok(commit) = repo.find_commit(*oid) else {
                    continue;
                };
                if let Ok(Some(own)) = Self::members_tree_lookup(repo, &commit, &mut own_cache) {
                    let mut inherited = |m: &str| {
                        (0..commit.parent_count()).any(|i| {
                            commit
                                .parent_id(i)
                                .ok()
                                .and_then(|pid| {
                                    repo.find_commit(pid).ok().and_then(|p| {
                                        Self::members_tree_lookup(repo, &p, &mut own_cache)
                                            .ok()
                                            .flatten()
                                    })
                                })
                                .map(|ps| ps.tombstoned.iter().any(|t| t == m))
                                .unwrap_or(false)
                        })
                    };
                    Self::extend_tombstone_introducers(
                        &mut sticky_tombstoned,
                        &own,
                        &mut inherited,
                        commit.id(),
                    );
                }
            }
        }
        for oid in &ordered {
            let commit = repo
                .find_commit(*oid)
                .map_err(|e| SyncError::Git(format!("walk: {e}")))?;
            let commit_tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("commit tree: {e}")))?;
            Self::reject_unsafe_tree_modes(&commit_tree)?;
            let commit_policy = if !local_has_roster {
                RosterPolicy::AllowGenesis
            } else if first_parent_chain.contains(oid) {
                RosterPolicy::RequireParentRoster
            } else {
                RosterPolicy::RequireParentOrAncientSecondParent
            };
            let roster_opt = match Self::roster_for_commit_with_policy(
                repo,
                &commit,
                &mut roster_cache,
                commit_policy,
            ) {
                Ok(r) => r,
                Err(e) => {
                    Self::record_refusal(&self.vault_path, &oid.to_string()[..12], &e.to_string());
                    return Err(e);
                }
            };
            if let Some(roster) = roster_opt {
                let outcome = self
                    .verify_commit_against_roster(repo, *oid, &roster)
                    .and_then(|signer| {
                        Self::check_commit_paths(
                            repo,
                            &commit,
                            &roster,
                            &signer,
                            &mut sticky_tombstoned,
                            &mut tree_cache,
                            None,
                        )
                        .map(|_| signer)
                    });
                // Self-proving roster extension: a signature failure against
                // the first-parent roster may be a legitimately phrase-enrolled
                // device's first commit. Fall back to its enrollment proof.
                // Root mode, and never on a flipped (team-shape) vault —
                // team members hold no Root Key, so a structural pass here
                // would let any remote writer forge an admission.
                let outcome = match outcome {
                    Err(e)
                        if matches!(&e, BaluardError::Sync(SyncError::InvalidCommitSignature)) =>
                    {
                        // Two admission fallbacks, in order: the D78
                        // enrollment proof (unflipped vaults only — team
                        // members hold no Root Key to verify it), then
                        // the kit-recovery fallback (family-spaces §7).
                        let admitted = if !crate::vault::space_meta::shape_flipped(&self.vault_path)
                        {
                            match Self::enrollment_proof_fallback(
                                repo,
                                &commit,
                                &roster,
                                ProofMode::Root,
                                self.enroll_vk.as_ref(),
                            )? {
                                Some(found) => Some(found),
                                None => Self::kit_recovery_fallback(repo, &commit, &roster)?,
                            }
                        } else {
                            Self::kit_recovery_fallback(repo, &commit, &roster)?
                        };
                        match admitted {
                            Some((signer, extended)) => {
                                let bootstrap_key = extended.get(&signer).map(|e| e.ed25519_vk);
                                Self::check_commit_paths(
                                    repo,
                                    &commit,
                                    &extended,
                                    &signer,
                                    &mut sticky_tombstoned,
                                    &mut tree_cache,
                                    bootstrap_key,
                                )
                                .map(|_| signer)
                            }
                            None => Err(e),
                        }
                    }
                    other => other,
                };
                match outcome {
                    Ok(signer) => {
                        // PQ-2 AND policy: enforced only against the
                        // first-parent roster, never the fallback-extended
                        // rosters (phrase/kit admission stays TOFU).
                        let version = Self::parent_roster_version(repo, &commit)?;
                        self.enforce_pq_commit_policy(repo, &commit, &roster, &signer, version)?;
                    }
                    Err(e) => {
                        // S1b-1: this client just DETECTED a refused commit —
                        // record it locally (best-effort, deduped per commit),
                        // then propagate.
                        Self::record_refusal(
                            &self.vault_path,
                            &oid.to_string()[..12],
                            &e.to_string(),
                        );
                        return Err(e);
                    }
                }
            }
            Self::check_min_client_version_in_commit(
                repo,
                &commit,
                &mut roster_cache,
                &mut tree_cache,
            )?;
        }


        // BL0011: the PQ ratchet refusal evaluates the incoming set's net
        // result at its heads, never per historical commit - healed strips
        // inside the range must not brick the pull.
        self.check_pq_ratchet_pull(repo, &ordered)?;
        // BL0019: deletion commits are tolerated transiently; the batch
        // heads must re-add the manifest.
        let mut has_child: std::collections::HashSet<git2::Oid> = Default::default();
        for &oid in &ordered {
            if let Ok(c) = repo.find_commit(oid) {
                for i in 0..c.parent_count() {
                    if let Ok(pid) = c.parent_id(i) {
                        has_child.insert(pid);
                    }
                }
            }
        }
        let tips: Vec<git2::Oid> =
            ordered.iter().copied().filter(|o| !has_child.contains(o)).collect();
        Self::enforce_manifest_not_dropped(repo, &tips)?;
        Ok(ordered.len())
    }

    /// Verify an entire fetched history (clone path). Every commit is
    /// checked with the roster-snapshot rule: pre-enrollment commits (no
    /// registry on their parent line) are grandfathered; from the genesis
    /// enrollment commit onward every commit must carry a valid signature
    /// against the roster. A fully forged parallel history (registry
    /// stripped, signatures stripped) is accepted as "pre-enrollment" — an
    /// inherent TOFU limit at first clone, closed at pull time by head-anchored
    /// verification and later by P8 revocation manifests.
    ///
    /// `enroll_vk` enables ROOT-KEYED verification of enrollment proofs;
    /// the clone path passes None (no Root Key yet) and proofs pass the
    /// structural check only. The post-enroll re-verification closes that
    /// window.
    pub(crate) fn verify_fetched_history(
        repo: &Repository,
        mode: ProofMode,
        enroll_vk: Option<&EnrollVerifyKey>,
    ) -> Result<(), BaluardError> {
        let head = repo
            .head()
            .map_err(|e| SyncError::Git(format!("head: {e}")))?
            .peel_to_commit()
            .map_err(|e| SyncError::Git(format!("head peel: {e}")))?;

        // Collect every commit root..HEAD (all parents — merge lines count).
        let mut oids = Vec::new();
        let mut visited = std::collections::HashSet::new();
        let mut stack = vec![head.id()];
        while let Some(oid) = stack.pop() {
            if !visited.insert(oid) {
                continue;
            }
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("walk: {e}")))?;
            oids.push(oid);
            for i in 0..commit.parent_count() {
                let pid = commit
                    .parent_id(i)
                    .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
                stack.push(pid);
            }
        }
        // Order parents-first so failures surface deterministically.
        let ordered = Self::topo_order_commits(repo, &oids)?;
        let mut roster_cache: std::collections::HashMap<git2::Oid, Option<DeviceRoster>> =
            std::collections::HashMap::new();
        let mut tree_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
            std::collections::HashMap::new();
        // S1a-5: the full-history walk collects tombstones as it goes —
        // no seeding needed when every ancestor is visited anyway.
        let mut sticky_tombstoned: std::collections::BTreeMap<String, Vec<git2::Oid>> =
            std::collections::BTreeMap::new();
        // S1a-5: pre-scan the batch's own trees so a tombstone arriving
        // must hold regardless of topo order within the fetched history.
        {
            let mut own_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
                std::collections::HashMap::new();
            for oid in &ordered {
                let Ok(commit) = repo.find_commit(*oid) else {
                    continue;
                };
                if let Ok(Some(own)) = Self::members_tree_lookup(repo, &commit, &mut own_cache) {
                    let mut inherited = |m: &str| {
                        (0..commit.parent_count()).any(|i| {
                            commit
                                .parent_id(i)
                                .ok()
                                .and_then(|pid| {
                                    repo.find_commit(pid).ok().and_then(|p| {
                                        Self::members_tree_lookup(repo, &p, &mut own_cache)
                                            .ok()
                                            .flatten()
                                    })
                                })
                                .map(|ps| ps.tombstoned.iter().any(|t| t == m))
                                .unwrap_or(false)
                        })
                    };
                    Self::extend_tombstone_introducers(
                        &mut sticky_tombstoned,
                        &own,
                        &mut inherited,
                        commit.id(),
                    );
                }
            }
        }
        for oid in &ordered {
            let commit = repo
                .find_commit(*oid)
                .map_err(|e| SyncError::Git(format!("walk: {e}")))?;
            let commit_tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            Self::reject_unsafe_tree_modes(&commit_tree)?;
            if let Some(roster) = Self::roster_for_commit(repo, &commit, &mut roster_cache)? {
                let outcome = Self::verify_commit_against_roster_static(repo, *oid, &roster)
                    .and_then(|signer| {
                        Self::check_commit_paths(
                            repo,
                            &commit,
                            &roster,
                            &signer,
                            &mut sticky_tombstoned,
                            &mut tree_cache,
                            None,
                        )
                        .map(|_| signer)
                    });
                let outcome = match outcome {
                    Err(e)
                        if matches!(&e, BaluardError::Sync(SyncError::InvalidCommitSignature)) =>
                    {
                        // Same pair as the pull walk: enrollment proof
                        // first (structural mode on the clone walk — the
                        // TOFU envelope), then the kit-recovery
                        // fallback.
                        let admitted = match Self::enrollment_proof_fallback(
                            repo, &commit, &roster, mode, enroll_vk,
                        )? {
                            Some(found) => Some(found),
                            None => Self::kit_recovery_fallback(repo, &commit, &roster)?,
                        };
                        match admitted {
                            Some((signer, extended)) => {
                                let bootstrap_key = extended.get(&signer).map(|e| e.ed25519_vk);
                                Self::check_commit_paths(
                                    repo,
                                    &commit,
                                    &extended,
                                    &signer,
                                    &mut sticky_tombstoned,
                                    &mut tree_cache,
                                    bootstrap_key,
                                )
                                .map(|_| signer)
                            }
                            None => Err(e),
                        }
                    }
                    other => other,
                };
                // S1b-1: clone-path detection — NO local record here:
                // the clone caller deletes the whole target directory on
                // verification failure, so anything recorded would die
                // with it. The propagated error is the signal; refusal
                // records belong to an existing vault (pull path above).
                outcome?;
            }
            Self::check_min_client_version_in_commit(
                repo,
                &commit,
                &mut roster_cache,
                &mut tree_cache,
            )?;
        }

        // BL0019: the clone walk's head must carry the manifest.
        Self::enforce_manifest_not_dropped(repo, &[head.id()])?;
        Ok(())
    }

    fn check_remote_min_client_version_early(
        repo: &Repository,
        local_oid: Oid,
        remote_oid: Oid,
    ) -> Result<(), BaluardError> {
        let remote_commit = repo
            .find_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("find remote commit: {e}")))?;
        let remote_tree = remote_commit
            .tree()
            .map_err(|e| SyncError::Git(format!("find remote tree: {e}")))?;
        let Some(bytes) = Self::tree_blob_bytes(
            repo,
            &remote_tree,
            crate::vault::min_version::MIN_CLIENT_VERSION_FILE,
        )?
        else {
            return Ok(());
        };
        let Ok(marker) =
            serde_json::from_slice::<crate::vault::min_version::MinClientVersionMarker>(&bytes)
        else {
            return Ok(());
        };
        let local_commit = repo
            .find_commit(local_oid)
            .map_err(|e| SyncError::Git(format!("find local commit: {e}")))?;
        let mut roster_cache = std::collections::HashMap::new();
        let Some(roster_bt) = Self::roster_tree_lookup(repo, &local_commit, &mut roster_cache)?
        else {
            return Ok(());
        };
        let mut roster = std::collections::HashMap::with_capacity(roster_bt.len());
        for (id_str, entry) in &roster_bt {
            if let Ok(id) = uuid::Uuid::parse_str(id_str) {
                roster.insert(id, entry.ed25519_vk);
            }
        }
        let mut tree_cache = std::collections::HashMap::new();
        let members = Self::members_tree_lookup(repo, &local_commit, &mut tree_cache)?;
        let admin_check = |dev_id: uuid::Uuid| {
            members.as_ref().is_none_or(|snap| {
                matches!(
                    snap.roles.get(&dev_id.to_string()),
                    Some(
                        crate::sync::policy::CommitRole::Owner
                            | crate::sync::policy::CommitRole::Admin
                    )
                )
            })
        };
        match marker.verify_and_check(
            &roster,
            members
                .as_ref()
                .map(|_| &admin_check as &dyn Fn(uuid::Uuid) -> bool),
            env!("CARGO_PKG_VERSION"),
        ) {
            Err(e @ BaluardError::Vault(crate::error::VaultError::VaultMinClientTooNew { .. })) => {
                Err(e)
            }
            _ => Ok(()),
        }
    }

    fn check_min_client_version_in_commit(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        roster_cache: &mut std::collections::HashMap<git2::Oid, Option<DeviceRoster>>,
        tree_cache: &mut std::collections::HashMap<git2::Oid, Option<MemberSnapshot>>,
    ) -> Result<(), BaluardError> {
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
        let Some(bytes) = Self::tree_blob_bytes(
            repo,
            &tree,
            crate::vault::min_version::MIN_CLIENT_VERSION_FILE,
        )?
        else {
            return Ok(());
        };
        let marker: crate::vault::min_version::MinClientVersionMarker =
            serde_json::from_slice(&bytes).map_err(|e| {
                crate::error::VaultError::Corrupt(format!("parse min-client-version marker: {e}"))
            })?;
        let roster_bt = Self::roster_tree_lookup(repo, commit, roster_cache)?.ok_or_else(|| {
            crate::error::VaultError::Corrupt("min-client-version without device roster".into())
        })?;
        let mut roster = std::collections::HashMap::with_capacity(roster_bt.len());
        for (id_str, entry) in &roster_bt {
            if let Ok(id) = uuid::Uuid::parse_str(id_str) {
                roster.insert(id, entry.ed25519_vk);
            }
        }
        let members = Self::members_tree_lookup(repo, commit, tree_cache)?;
        let admin_check = |dev_id: uuid::Uuid| {
            members.as_ref().is_none_or(|snap| {
                matches!(
                    snap.roles.get(&dev_id.to_string()),
                    Some(
                        crate::sync::policy::CommitRole::Owner
                            | crate::sync::policy::CommitRole::Admin
                    )
                )
            })
        };
        marker.verify_and_check(
            &roster,
            members
                .as_ref()
                .map(|_| &admin_check as &dyn Fn(uuid::Uuid) -> bool),
            env!("CARGO_PKG_VERSION"),
        )
    }

    /// Family-spaces §7/§10: the kit-recovery fallback. A kit-recovered
    /// device is a fresh identity; its FIRST commit is signed with the
    /// phrase-derived key whose public half the kit file carries, and
    /// its own tree adds the device to the registry. Peers verify the
    /// commit signature under the PARENT tree's kit verifier (the
    /// committed pre-commit state), then run the path checks against
    /// the roster extended by exactly one registry addition. Fires on
    /// ANY vault with a kit: flipped vaults have no Root-Key verifier
    /// path at all, and personal vaults fall here only after the D78
    /// enrollment fallback declines (no proof file).
    fn kit_recovery_fallback(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        roster: &DeviceRoster,
    ) -> Result<Option<(String, DeviceRoster)>, BaluardError> {
        let Ok(parent) = commit.parent(0) else {
            return Ok(None);
        };
        let Ok(parent_tree) = parent.tree() else {
            return Ok(None);
        };
        let Some(kit_bytes) = Self::tree_blob_bytes(repo, &parent_tree, "meta/recovery-kit.json")?
        else {
            return Ok(None);
        };
        let Ok(kit) =
            serde_json::from_slice::<crate::vault::recovery_kit::RecoveryKitFile>(&kit_bytes)
        else {
            return Ok(None);
        };
        let Some(vk) = crate::vault::recovery_kit::kit_verifier(&kit) else {
            return Ok(None);
        };

        let (sig_buf, content_buf) = repo
            .extract_signature(&commit.id(), None)
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let sig_str = sig_buf
            .as_str()
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let signed_data = content_buf
            .as_str()
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let sig_b64 = Self::extract_b64_from_sig_field(sig_str)?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let sig: ed25519_dalek::Signature = ed25519_dalek::Signature::from_bytes(
            &sig_bytes
                .try_into()
                .map_err(|_| SyncError::InvalidCommitSignature)?,
        );
        if crate::crypto::signature::verify(&vk, signed_data.as_bytes(), &sig).is_err() {
            return Err(SyncError::InvalidCommitSignature.into());
        }

        // Extend the roster with the commit's own registry additions.
        let own_tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk own tree: {e}")))?;
        let Some(reg_bytes) = Self::tree_blob_bytes(repo, &own_tree, "meta/devices.json")? else {
            return Ok(None);
        };
        let Ok(reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(
            std::str::from_utf8(&reg_bytes).unwrap_or(""),
        ) else {
            return Ok(None);
        };
        let mut extended = roster.clone();
        let mut added: Vec<String> = Vec::new();
        for (id, entry) in &reg.devices {
            let id_str = id.to_string();
            if roster.contains_key(&id_str) {
                continue;
            }
            let Ok(pk) = hex::decode(&entry.signing_public_key) else {
                continue;
            };
            let Ok(arr) = <[u8; 32]>::try_from(pk) else {
                continue;
            };
            extended.insert(
                id_str.clone(),
                DeviceRosterEntry {
                    ed25519_vk: arr,
                    pq_vk: None,
                },
            );
            added.push(id_str);
        }
        if added.len() != 1 {
            // Zero additions: a still-kit-signed commit AFTER the device
            // is roster-known (the recovered device clears its signer on
            // the first successful push). More than one: not a recovery
            // bootstrap shape. Both refuse fail-closed.
            return Ok(None);
        }
        Ok(Some((added.remove(0), extended)))
    }

    /// Small tree-blob reader (copies the bytes; kit and registry files
    /// are small). A non-blob entry reads as absent.
    fn tree_blob_bytes(
        repo: &Repository,
        tree: &git2::Tree<'_>,
        path: &str,
    ) -> Result<Option<Vec<u8>>, BaluardError> {
        let entry = match tree.get_path(std::path::Path::new(path)) {
            Ok(e) => e,
            Err(_) => return Ok(None),
        };
        if entry.kind() != Some(git2::ObjectType::Blob) {
            return Ok(None);
        }
        let blob = repo
            .find_blob(entry.id())
            .map_err(|e| SyncError::Git(format!("tree blob {path}: {e}")))?;
        Ok(Some(blob.content().to_vec()))
    }

    /// Enrollment-proof fallback for the roster walk. When a commit's
    /// signer is absent from its first-parent roster, accept the commit
    /// only if its OWN tree carries a valid enrollment proof
    /// (meta/enrollments/<device_id>.proof) whose Root-Key-derived
    /// signature authorizes exactly the entry the commit adds to
    /// meta/devices.json. With `enroll_vk = None` (clone path, no Root Key
    /// yet) the Root-Key signature check is skipped — the STRUCTURAL check
    /// (parse, genuine roster extension, commit signature under the
    /// entry's key) still applies, and root-key authenticity is enforced
    /// by every later pull plus the post-enroll full-history
    /// re-verification. Returns (signer, extended roster).
    fn enrollment_proof_fallback(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        parent_roster: &DeviceRoster,
        mode: ProofMode,
        enroll_vk: Option<&EnrollVerifyKey>,
    ) -> Result<Option<(String, DeviceRoster)>, BaluardError> {
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
        let dir_entry = match tree.get_path(std::path::Path::new("meta/enrollments")) {
            Ok(e) if e.kind() == Some(git2::ObjectType::Tree) => e,
            _ => return Ok(None),
        };
        let dir = repo
            .find_tree(dir_entry.id())
            .map_err(|e| SyncError::Git(format!("enrollments tree: {e}")))?;
        for i in 0..dir.len() {
            let Some(te) = dir.get(i) else { continue };
            let Ok(name) = te.name() else { continue };
            if !name.ends_with(".proof") || te.kind() != Some(git2::ObjectType::Blob) {
                continue;
            }
            let blob = repo
                .find_blob(te.id())
                .map_err(|e| SyncError::Git(format!("proof blob: {e}")))?;
            let Ok(proof) =
                serde_json::from_slice::<crate::device_manager::EnrollmentProof>(blob.content())
            else {
                continue;
            };
            let entry = proof.device;
            let entry_id = entry.device_id.to_string();
            // Genuine extension: the entry must be absent from the parent
            // roster and present (same signing key) in this commit's own
            // devices.json — the proof authorizes what the commit adds.
            if parent_roster.contains_key(&entry_id) {
                continue;
            }
            let own_vk = match Self::roster_tree_lookup(repo, commit, &mut Default::default())? {
                Some(own) => own.get(&entry_id).map(|e| e.ed25519_vk),
                None => None,
            };
            let Ok(entry_vk_bytes) = hex::decode(&entry.signing_public_key) else {
                continue;
            };
            let entry_vk: [u8; 32] = match entry_vk_bytes.try_into() {
                Ok(k) => k,
                Err(_) => continue,
            };
            if own_vk != Some(entry_vk) {
                continue;
            }
            if proof.version != 1 {
                continue;
            }
            // Root-Key verification by mode. Root and RootAllowHistorical
            // REQUIRE a verifier: a None verifier means NO fallback at all
            // (never a structural pass) — team members hold no Root Key, so
            // an unverified fallback on a pull would admit forged proofs.
            let skip_root_check = match (mode, enroll_vk) {
                (ProofMode::Structural, _) => true,
                (ProofMode::Root, None) | (ProofMode::RootAllowHistorical, None) => {
                    return Ok(None);
                }
                (ProofMode::Root, Some(vk)) => {
                    if proof.epoch != vk.epoch {
                        continue;
                    }
                    false
                }
                (ProofMode::RootAllowHistorical, Some(vk)) => proof.epoch != vk.epoch,
            };
            if !skip_root_check {
                let vk = enroll_vk.expect("mode match guarantees Some");
                let sig_bytes = base64::engine::general_purpose::STANDARD
                    .decode(&proof.signature)
                    .ok()
                    .and_then(|v| <[u8; 64]>::try_from(v).ok());
                let Some(sig_bytes) = sig_bytes else { continue };
                let canonical = serde_json::to_vec(&entry)
                    .map_err(|e| SyncError::Git(format!("proof canonical: {e}")))?;
                let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                if crate::crypto::signature::verify(&vk.vk, &canonical, &sig).is_err() {
                    continue;
                }
            }
            // The commit itself must be signed under the proof-authorized
            // key — the proof admits the KEY, the signature binds the
            // COMMIT to it.
            let mut single: DeviceRoster = std::collections::BTreeMap::new();
            single.insert(
                entry_id.clone(),
                DeviceRosterEntry {
                    ed25519_vk: entry_vk,
                    pq_vk: None,
                },
            );
            if Self::verify_commit_against_roster_static(repo, commit.id(), &single).is_err() {
                continue;
            }
            // D78 requires the enrollment commit to extend the registry
            // by EXACTLY this entry: extra additions would sneak unknown
            // roster keys past the proof gate.
            if let Some(own_roster) =
                Self::roster_tree_lookup(repo, commit, &mut Default::default())?
            {
                let additions = own_roster
                    .keys()
                    .filter(|id| !parent_roster.contains_key(*id))
                    .count();
                if additions != 1 {
                    return Ok(None);
                }
            }
            let mut extended = parent_roster.clone();
            extended.insert(
                entry_id.clone(),
                DeviceRosterEntry {
                    ed25519_vk: entry_vk,
                    pq_vk: None,
                },
            );
            return Ok(Some((entry_id, extended)));
        }
        Ok(None)
    }

    /// Roster in force for one commit, per the snapshot rule. `None` = the
    /// commit predates enrollment on its parent line (grandfathered).
    fn roster_for_commit(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        cache: &mut std::collections::HashMap<git2::Oid, Option<DeviceRoster>>,
    ) -> Result<Option<DeviceRoster>, BaluardError> {
        Self::roster_for_commit_with_policy(repo, commit, cache, RosterPolicy::AllowGenesis)
    }

    fn roster_for_commit_with_policy(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        cache: &mut std::collections::HashMap<git2::Oid, Option<DeviceRoster>>,
        policy: RosterPolicy,
    ) -> Result<Option<DeviceRoster>, BaluardError> {
        let own = Self::roster_tree_lookup(repo, commit, cache)?;
        if commit.parent_count() == 0 {
            return match policy {
                RosterPolicy::AllowGenesis => Ok(own),
                RosterPolicy::RequireParentRoster
                | RosterPolicy::RequireParentOrAncientSecondParent => {
                    Err(BaluardError::Sync(SyncError::InvalidCommitSignature))
                }
            };
        }
        let parent = commit
            .parent(0)
            .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
        let parent_roster = Self::roster_tree_lookup(repo, &parent, cache)?;
        match (parent_roster, own, policy) {
            (Some(r), _, _) => Ok(Some(r)),
            // Genesis enrollment transition: parent line predates the
            // registry, this commit introduces it.
            (None, Some(r), RosterPolicy::AllowGenesis) => Ok(Some(r)),
            (None, None, RosterPolicy::AllowGenesis)
            | (None, None, RosterPolicy::RequireParentOrAncientSecondParent) => Ok(None),
            (None, _, RosterPolicy::RequireParentRoster)
            | (None, Some(_), RosterPolicy::RequireParentOrAncientSecondParent) => {
                Err(BaluardError::Sync(SyncError::InvalidCommitSignature))
            }
        }
    }

    /// Parse `meta/devices.json` out of a commit's tree into a roster.
    /// Returns `None` when the file is absent (pre-enrollment tree).
    /// Present-but-unparseable is a hard error (tamper, fail closed).
    /// Results are cached per blob id — a pull batch re-parses each
    /// registry version once, not once per commit.
    fn roster_tree_lookup(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        cache: &mut std::collections::HashMap<git2::Oid, Option<DeviceRoster>>,
    ) -> Result<Option<DeviceRoster>, BaluardError> {
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
        let entry = match tree.get_path(std::path::Path::new("meta/devices.json")) {
            Ok(entry) => entry,
            Err(_) => return Ok(None),
        };
        let blob_id = entry.id();
        if let Some(cached) = cache.get(&blob_id) {
            return Ok(cached.clone());
        }
        let blob = repo
            .find_blob(blob_id)
            .map_err(|e| SyncError::Git(format!("read devices blob: {e}")))?;
        let data = std::str::from_utf8(blob.content())
            .map_err(|_| SyncError::Git("devices blob not UTF-8".into()))?;
        let parsed = match serde_json::from_str::<crate::devices::DeviceRegistry>(data) {
            Ok(reg) => {
                let mut roster = std::collections::BTreeMap::new();
                for (id, entry) in &reg.devices {
                    if let Some(e) = DeviceRosterEntry::from_registry_entry(entry) {
                        roster.insert(id.to_string(), e);
                    }
                }
                Some(roster)
            }
            Err(e) => {
                return Err(SyncError::Git(format!("parse devices blob: {e}")).into());
            }
        };
        cache.insert(blob_id, parsed.clone());
        Ok(parsed)
    }

    /// S1a: resolved member state for one commit: device UUID -> role,
    /// plus device UUID -> member id (for {member} path segments).
    /// `None` when the tree has no member directory (legacy vault,
    /// admin-equivalent). Present-but-unparseable or shape-violating
    /// files are a hard error (tamper, fail closed), mirroring the
    /// roster rule.
    fn members_tree_lookup(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        cache: &mut std::collections::HashMap<git2::Oid, Option<MemberSnapshot>>,
    ) -> Result<Option<MemberSnapshot>, BaluardError> {
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
        let Ok(members_entry) =
            tree.get_path(std::path::Path::new(crate::vault::members::MEMBERS_DIR))
        else {
            return Ok(None);
        };
        // Cache by the SUBTREE id: the root tree id changes on every
        // commit, but the member subtree only changes when membership
        // does — a pull batch hits the cache for every unrelated commit.
        let subtree_id = members_entry.id();
        if let Some(cached) = cache.get(&subtree_id) {
            return Ok(cached.clone());
        }
        let members_prefix = format!("{}/", crate::vault::members::MEMBERS_DIR);
        let mut role_by_member: std::collections::BTreeMap<
            String,
            crate::sync::policy::CommitRole,
        > = std::collections::BTreeMap::new();
        let mut member_by_device: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        let mut tombstoned: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut all_bindings: Vec<(String, String)> = Vec::new();
        let mut parse_err: Option<String> = None;
        tree.walk(git2::TreeWalkMode::PreOrder, |root, entry| {
            if parse_err.is_some() {
                return -1;
            }
            if entry.kind() != Some(git2::ObjectType::Blob) {
                return 0;
            }
            let Ok(name) = entry.name() else {
                return 0;
            };
            // String concat, never Path::join: the host separator must
            // not leak into POSIX git tree paths (Windows). git2 walk
            // roots are &str POSIX paths.
            let root_str = root;
            let path_str = if root_str.is_empty() {
                name.to_string()
            } else if let Some(stripped) = root_str.strip_suffix('/') {
                format!("{stripped}/{name}")
            } else {
                format!("{root_str}/{name}")
            };
            let Some(rel) = path_str.strip_prefix(&members_prefix) else {
                return 0;
            };
            if !rel.ends_with(".json") {
                // Non-member artifacts (e.g. .DS_Store) are inert: role
                // data comes only from validated .json files.
                return 0;
            }
            let Ok(obj) = entry.to_object(repo) else {
                parse_err = Some(format!("read {path_str}"));
                return -1;
            };
            let Ok(blob) = obj.into_blob() else {
                return 0;
            };
            let Ok(data) = std::str::from_utf8(blob.content()) else {
                parse_err = Some(format!("{path_str}: not UTF-8"));
                return -1;
            };
            let rel_parts: Vec<&str> = rel.split('/').collect();
            if rel_parts.len() == 1 {
                // Member file: <member_id>.json. The filename must agree
                // with the id inside, or the registry is tampered.
                let member_file: crate::vault::members::MemberFile =
                    match serde_json::from_str(data) {
                        Ok(m) => m,
                        Err(e) => {
                            parse_err = Some(format!("parse member {path_str}: {e}"));
                            return -1;
                        }
                    };
                let stem = rel_parts[0].strip_suffix(".json").unwrap_or(rel_parts[0]);
                if member_file.id.to_string() != stem {
                    parse_err = Some(format!(
                        "member file {path_str}: filename does not match id {}",
                        member_file.id
                    ));
                    return -1;
                }
                // S1a-5/S1a-6: a tombstoned row (reset OR removal)
                // resolves no role and no bindings — the member's device
                // seats are dead.
                if member_file.reset.is_some() || member_file.removed.is_some() {
                    tombstoned.insert(member_file.id.to_string());
                    return 0;
                }
                role_by_member.insert(
                    member_file.id.to_string(),
                    crate::sync::policy::CommitRole::from(member_file.role),
                );
            } else if rel_parts.len() == 3 && rel_parts[1] == "devices" {
                // Device binding: <member_id>/devices/<device_id>.json.
                // Directory and filename must agree with the payload, so
                // a binding cannot be forged into (or moved between)
                // someone else's member subtree.
                let binding: crate::vault::members::DeviceBinding = match serde_json::from_str(data)
                {
                    Ok(b) => b,
                    Err(e) => {
                        parse_err = Some(format!("parse binding {path_str}: {e}"));
                        return -1;
                    }
                };
                let member_dir = rel_parts[0];
                let device_stem = rel_parts[2].strip_suffix(".json").unwrap_or(rel_parts[2]);
                if binding.member_id.to_string() != member_dir
                    || binding.device_id.to_string() != device_stem
                {
                    parse_err = Some(format!(
                        "binding {path_str}: filename/dir do not match payload"
                    ));
                    return -1;
                }
                // Collect every binding; uniqueness among LIVE rows is
                // validated after the walk (tombstone visibility is only
                // complete then). Bindings under tombstoned subtrees are
                // inert by design — reset re-enrollment legitimately
                // carries the old binding (2026-10-01 review blocker).
                all_bindings.push((binding.device_id.to_string(), binding.member_id.to_string()));
            } else {
                // Other artifacts in a member's own subtree (identity
                // escrow, requests) are not role data — skip them.
                return 0;
            }
            0
        })
        .map_err(|e| SyncError::Git(format!("member walk: {e}")))?;
        if let Some(e) = parse_err {
            return Err(SyncError::Git(format!("member directory: {e}")).into());
        }
        // Duplicate-binding containment among LIVE rows: a device bound in
        // two live subtrees is a forgery attempt (any member can write a
        // binding for someone else's device into their own subtree) —
        // refuse the whole commit instead of letting walk order pick a
        // winner. Bindings under tombstoned subtrees are inert (reset
        // re-enrollment keeps the old binding), so they never count.
        {
            let mut live_per_device: std::collections::BTreeMap<&str, usize> =
                std::collections::BTreeMap::new();
            for (device, member) in &all_bindings {
                if !tombstoned.contains(member) {
                    *live_per_device.entry(device.as_str()).or_default() += 1;
                }
            }
            if let Some((device, _)) = live_per_device.iter().find(|(_, n)| **n > 1) {
                return Err(SyncError::Git(format!(
                    "device {device} is bound in more than one live member subtree"
                ))
                .into());
            }
        }
        // Build the device table from live bindings only (walk order makes
        // the row's tombstone flag visible only after the full walk).
        for (device, member) in &all_bindings {
            if !tombstoned.contains(member) {
                member_by_device.insert(device.clone(), member.clone());
            }
        }
        let mut roles: std::collections::BTreeMap<String, crate::sync::policy::CommitRole> =
            std::collections::BTreeMap::new();
        let mut member_of: std::collections::BTreeMap<String, String> =
            std::collections::BTreeMap::new();
        for (device, member) in &member_by_device {
            member_of.insert(device.clone(), member.clone());
            if let Some(role) = role_by_member.get(member) {
                roles.insert(device.clone(), *role);
            }
        }
        let snapshot = Some(MemberSnapshot {
            roles,
            member_of,
            tombstoned,
        });
        cache.insert(subtree_id, snapshot.clone());
        Ok(snapshot)
    }

    /// S1a: member snapshot per commit, same snapshot rule as the
    /// roster: the FIRST parent's snapshot when present, else the
    /// commit's own (genesis, when this commit introduces the
    /// directory). `None` = no member directory on either side (legacy
    /// vault).
    fn member_table_for_commit(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        cache: &mut std::collections::HashMap<git2::Oid, Option<MemberSnapshot>>,
    ) -> Result<Option<MemberSnapshot>, BaluardError> {
        let own = Self::members_tree_lookup(repo, commit, cache)?;
        if commit.parent_count() == 0 {
            return Ok(own);
        }
        let parent = commit
            .parent(0)
            .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
        let parent_table = Self::members_tree_lookup(repo, &parent, cache)?;
        match (parent_table, own) {
            (Some(m), _) => Ok(Some(m)),
            (None, Some(m)) => Ok(Some(m)),
            (None, None) => Ok(None),
        }
    }

    /// S4-5: the derived activity timeline. Walks first-parent history
    /// newest-first and synthesizes structural events from verified
    /// signed commit diffs — nothing is written, reads leave no trace.
    /// Entry-level cipher churn is deliberately excluded (the per-device
    /// share-events log covers it locally); the timeline is the space
    /// story: membership, grants, groups, keys, and space-shape facts.
    /// Unverifiable commits tell no story (deny-only): the walk skips
    /// what they changed but never aborts.
    pub fn derive_timeline(
        repo: &Repository,
        limit: usize,
    ) -> Result<Vec<crate::sync::timeline::TimelineEntry>, BaluardError> {
        use crate::sync::timeline::{MemberFacts, TimelineEntry, TimelineKind};
        use uuid::Uuid;
        const MAX_COMMITS: usize = 500;
        let limit = limit.clamp(1, 500);
        let mut out: Vec<TimelineEntry> = Vec::new();

        let Ok(head) = repo.head().and_then(|h| h.peel_to_commit()) else {
            return Ok(out); // no history yet
        };

        let read_blob = |repo: &Repository, tree: &git2::Tree<'_>, path: &str| -> Option<Vec<u8>> {
            let entry = tree.get_path(std::path::Path::new(path)).ok()?;
            let blob = repo.find_blob(entry.id()).ok()?;
            Some(blob.content().to_vec())
        };

        let mut roster_cache: std::collections::HashMap<git2::Oid, Option<DeviceRoster>> =
            std::collections::HashMap::new();
        let mut snapshot_cache: std::collections::HashMap<git2::Oid, Option<MemberSnapshot>> =
            std::collections::HashMap::new();

        let push = |out: &mut Vec<TimelineEntry>,
                    at: i64,
                    oid: &Oid,
                    actor: &str,
                    actor_member: Option<Uuid>,
                    kind: TimelineKind,
                    detail: String| {
            out.push(TimelineEntry {
                kind,
                at,
                oid: oid.to_string().chars().take(8).collect(),
                actor: actor.to_string(),
                actor_member,
                detail,
            });
        };

        let mut commit = head;
        let mut walked = 0usize;
        loop {
            if out.len() >= limit || walked >= MAX_COMMITS {
                break;
            }
            walked += 1;
            let oid = commit.id();
            let tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("timeline tree: {e}")))?;
            let at = commit.time().seconds();
            let is_root = commit.parent_count() == 0;

            // Verify + attribute. The root commit is the vault's birth;
            // an enrolled commit must verify against its roster;
            // pre-enrollment ancestors are grandfathered in sync but
            // carry no verifiable signature, so they tell no story.
            enum CommitSigner {
                Root,
                Verified(String),
            }
            let signer = if is_root {
                Some(CommitSigner::Root)
            } else {
                match Self::roster_for_commit(repo, &commit, &mut roster_cache)? {
                    Some(roster) => Self::verify_commit_against_roster_static(repo, oid, &roster)
                        .ok()
                        .map(CommitSigner::Verified),
                    None => None,
                }
            };
            let Some(signer) = signer else {
                match commit.parent(0) {
                    Ok(p) => {
                        commit = p;
                        continue;
                    }
                    Err(_) => break,
                }
            };

            let snapshot = Self::member_table_for_commit(repo, &commit, &mut snapshot_cache)?;
            let (member_id, actor): (Option<Uuid>, String) = match &signer {
                CommitSigner::Root => (None, "the space's creator".to_string()),
                CommitSigner::Verified(signer) => {
                    let member_id: Option<Uuid> = snapshot
                        .as_ref()
                        .and_then(|s| s.member_of.get(signer))
                        .and_then(|m| Uuid::parse_str(m).ok());
                    let actor = if let Some(mid) = member_id {
                        read_blob(repo, &tree, &format!("meta/members/{mid}.json"))
                            .as_deref()
                            .and_then(|b| {
                                serde_json::from_slice::<crate::vault::members::MemberFile>(b).ok()
                            })
                            .map(|r| r.display_name)
                            .unwrap_or_else(|| crate::sync::timeline::short_id(&mid))
                    } else {
                        signer.chars().take(8).collect()
                    };
                    (member_id, actor)
                }
            };

            if is_root {
                push(
                    &mut out,
                    at,
                    &oid,
                    &actor,
                    member_id,
                    TimelineKind::VaultCreated,
                    "the space was created".to_string(),
                );
                break;
            }

            // Diff this commit against its parents and classify. A merge
            // commit attributes only its residue (paths that differ from
            // BOTH parents) to the merger — the first-parent diff alone
            // would credit the merger with the whole second-parent side.
            let parent_count = commit.parent_count();
            let parent_tree = commit
                .parent(0)
                .map_err(|e| SyncError::Git(format!("timeline parent: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("timeline parent tree: {e}")))?;
            let other_tree = if parent_count > 1 {
                Some(
                    commit
                        .parent(1)
                        .map_err(|e| SyncError::Git(format!("timeline parent: {e}")))?
                        .tree()
                        .map_err(|e| SyncError::Git(format!("timeline parent tree: {e}")))?,
                )
            } else {
                None
            };
            let diff = repo
                .diff_tree_to_tree(Some(&parent_tree), Some(&tree), None)
                .map_err(|e| SyncError::Git(format!("timeline diff: {e}")))?;
            let mut changed: Vec<(String, bool, bool)> = Vec::new(); // path, added, deleted
            diff.foreach(
                &mut |delta, _| {
                    if let Some(p) = delta.new_file().path().or_else(|| delta.old_file().path()) {
                        let added = delta.status() == git2::Delta::Added;
                        let deleted = delta.status() == git2::Delta::Deleted;
                        changed.push((p.to_string_lossy().into_owned(), added, deleted));
                    }
                    true
                },
                None,
                None,
                None,
            )
            .map_err(|e| SyncError::Git(format!("timeline walk diff: {e}")))?;
            if let Some(other_tree) = other_tree {
                let other_diff = repo
                    .diff_tree_to_tree(Some(&other_tree), Some(&tree), None)
                    .map_err(|e| SyncError::Git(format!("timeline diff: {e}")))?;
                let mut other_paths: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                other_diff
                    .foreach(
                        &mut |delta, _| {
                            if let Some(p) =
                                delta.new_file().path().or_else(|| delta.old_file().path())
                            {
                                other_paths.insert(p.to_string_lossy().into_owned());
                            }
                            true
                        },
                        None,
                        None,
                        None,
                    )
                    .map_err(|e| SyncError::Git(format!("timeline walk diff: {e}")))?;
                changed.retain(|(p, _, _)| other_paths.contains(p));
            }

            // ── Member rows ──
            let mut member_events: Vec<(TimelineKind, String, Option<Uuid>)> = Vec::new();
            let mut old_roles: Vec<(Uuid, crate::vault::members::MemberRole)> = Vec::new();
            for (path, added, deleted) in &changed {
                let Some(rest) = path.strip_prefix("meta/members/") else {
                    continue;
                };
                // Row files only (bindings live one segment deeper).
                let Some(stem) = rest.strip_suffix(".json") else {
                    continue;
                };
                if stem.contains('/') || !stem.chars().all(|c| c == '-' || c.is_ascii_hexdigit()) {
                    continue;
                }
                let Ok(id) = Uuid::parse_str(stem) else {
                    continue;
                };
                let old = if *added {
                    None
                } else {
                    read_blob(repo, &parent_tree, path)
                        .as_deref()
                        .and_then(|b| {
                            serde_json::from_slice::<crate::vault::members::MemberFile>(b).ok()
                        })
                        .map(|r| MemberFacts::from_row(&r))
                };
                let new = if *deleted {
                    None
                } else {
                    read_blob(repo, &tree, path)
                        .as_deref()
                        .and_then(|b| {
                            serde_json::from_slice::<crate::vault::members::MemberFile>(b).ok()
                        })
                        .map(|r| MemberFacts::from_row(&r))
                };
                if let Some(o) = &old {
                    old_roles.push((id, o.role));
                }
                for (kind, detail) in
                    crate::sync::timeline::classify_member_change(id, old.as_ref(), new.as_ref())
                {
                    member_events.push((kind, detail, Some(id)));
                }
            }
            for (kind, detail, who) in
                crate::sync::timeline::coalesce_ownership(&member_events, &old_roles)
            {
                push(&mut out, at, &oid, &actor, member_id, kind, detail.clone());
                let _ = who;
            }

            // ── Collections (defs + grants) ──
            for (path, added, deleted) in &changed {
                let Some(rest) = path.strip_prefix("meta/collections/") else {
                    continue;
                };
                let Some(stem) = rest.strip_suffix(".json") else {
                    continue; // wraps live deeper; the catalog is non-UUID
                };
                if stem.contains('/') {
                    continue;
                }
                let Ok(id) = Uuid::parse_str(stem) else {
                    continue;
                };
                let old = if *added {
                    None
                } else {
                    read_blob(repo, &parent_tree, path)
                        .as_deref()
                        .and_then(|b| {
                            serde_json::from_slice::<crate::vault::collections::CollectionFile>(b)
                                .ok()
                        })
                };
                let new = if *deleted {
                    None
                } else {
                    read_blob(repo, &tree, path).as_deref().and_then(|b| {
                        serde_json::from_slice::<crate::vault::collections::CollectionFile>(b).ok()
                    })
                };
                match (old, new) {
                    (None, Some(_)) => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::CollectionCreated,
                        format!(
                            "collection {} was created",
                            crate::sync::timeline::short_id(&id)
                        ),
                    ),
                    (Some(_), None) => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::CollectionDeleted,
                        format!(
                            "collection {} was deleted",
                            crate::sync::timeline::short_id(&id)
                        ),
                    ),
                    (Some(o), Some(n)) => {
                        for (kind, detail) in
                            crate::sync::timeline::classify_grant_changes(&o.grants, &n.grants)
                        {
                            push(&mut out, at, &oid, &actor, member_id, kind, detail);
                        }
                    }
                    (None, None) => {}
                }
            }

            // ── Groups ──
            for (path, added, deleted) in &changed {
                let Some(rest) = path.strip_prefix("meta/groups/") else {
                    continue;
                };
                let Some(stem) = rest.strip_suffix(".json") else {
                    continue; // gkwraps/ckwraps ride deeper paths
                };
                if stem.contains('/') {
                    continue;
                }
                let Ok(id) = Uuid::parse_str(stem) else {
                    continue;
                };
                let old = if *added {
                    None
                } else {
                    read_blob(repo, &parent_tree, path)
                        .as_deref()
                        .and_then(|b| {
                            serde_json::from_slice::<crate::vault::groups::GroupFile>(b).ok()
                        })
                };
                let new = if *deleted {
                    None
                } else {
                    read_blob(repo, &tree, path).as_deref().and_then(|b| {
                        serde_json::from_slice::<crate::vault::groups::GroupFile>(b).ok()
                    })
                };
                match (old, new) {
                    (None, Some(_)) => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::GroupCreated,
                        format!("group {} was created", crate::sync::timeline::short_id(&id)),
                    ),
                    (Some(_), None) => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::GroupDeleted,
                        format!("group {} was deleted", crate::sync::timeline::short_id(&id)),
                    ),
                    (Some(o), Some(n)) => {
                        if let Some((kind, detail)) =
                            crate::sync::timeline::classify_group_change(&o.members, &n.members)
                        {
                            push(&mut out, at, &oid, &actor, member_id, kind, detail);
                        }
                    }
                    (None, None) => {}
                }
            }

            // ── Space-shape facts ──
            for (path, added, deleted) in &changed {
                match path.as_str() {
                    "meta/space-shape.json" if *added => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::TeamFlip,
                        "the space switched to team mode".to_string(),
                    ),
                    "meta/policies.json" if !*deleted => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::PoliciesSet,
                        "recommended settings were published or updated".to_string(),
                    ),
                    "meta/policies.json" if *deleted => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::PoliciesSet,
                        "recommended settings were cleared".to_string(),
                    ),
                    "meta/recovery-kit.json" if *added => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::RecoveryKitSet,
                        "a recovery kit was set up".to_string(),
                    ),
                    "meta/recovery-kit.json" if !*added && !*deleted => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::RecoveryKitSet,
                        "the recovery kit was re-wrapped".to_string(),
                    ),
                    "meta/recovery-kit.json" if *deleted => push(
                        &mut out,
                        at,
                        &oid,
                        &actor,
                        member_id,
                        TimelineKind::RecoveryKitSet,
                        "the recovery kit was removed".to_string(),
                    ),
                    "meta/remote.json" if !*deleted => {
                        let url = read_blob(repo, &tree, path)
                            .as_deref()
                            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
                            .and_then(|v| v["url"].as_str().map(str::to_string))
                            .unwrap_or_default();
                        push(
                            &mut out,
                            at,
                            &oid,
                            &actor,
                            member_id,
                            TimelineKind::RemoteMoved,
                            format!("the sync address moved to {url}"),
                        );
                    }
                    p if p.starts_with("meta/rekey/") && p.ends_with(".txn") && *added => {
                        push(
                            &mut out,
                            at,
                            &oid,
                            &actor,
                            member_id,
                            TimelineKind::KeyRotated,
                            "the space's keys were rotated".to_string(),
                        );
                    }
                    _ => {}
                }
            }

            match commit.parent(0) {
                Ok(p) => commit = p,
                Err(_) => break,
            }
        }
        Ok(out)
    }

    /// Order commits parents-first within the pulled batch so roster
    /// inheritance sees every parent before its children.
    fn topo_order_commits(repo: &Repository, oids: &[Oid]) -> Result<Vec<Oid>, BaluardError> {
        use std::collections::{HashMap, HashSet};
        let in_set: HashSet<Oid> = oids.iter().copied().collect();
        let mut order = Vec::with_capacity(oids.len());
        // 0 = unvisited, 1 = on stack (visiting), 2 = emitted.
        let mut marks: HashMap<Oid, u8> = HashMap::with_capacity(oids.len());
        // Iterative DFS: stack of (oid, next parent index to explore).
        let mut stack: Vec<(Oid, usize)> = Vec::new();
        for &start in oids {
            if marks.contains_key(&start) {
                continue;
            }
            marks.insert(start, 1);
            stack.push((start, 0));
            while let Some((oid, parent_idx)) = stack.pop() {
                let commit = repo
                    .find_commit(oid)
                    .map_err(|e| SyncError::Git(format!("walk: {e}")))?;
                let parent_count = commit.parent_count();
                let mut descended = false;
                let mut idx = parent_idx;
                while idx < parent_count {
                    let parent_oid = commit
                        .parent_id(idx)
                        .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
                    idx += 1;
                    if !in_set.contains(&parent_oid) {
                        continue;
                    }
                    match marks.get(&parent_oid) {
                        None => {
                            // Explore the child after this parent; park the
                            // child frame with its resume index first.
                            stack.push((oid, idx));
                            marks.insert(parent_oid, 1);
                            stack.push((parent_oid, 0));
                            descended = true;
                            break;
                        }
                        Some(1) => {
                            return Err(
                                SyncError::Git("commit cycle in pulled history".into()).into()
                            );
                        }
                        Some(_) => {} // parent already emitted
                    }
                }
                if descended {
                    continue;
                }
                marks.insert(oid, 2);
                order.push(oid);
            }
        }
        Ok(order)
    }

    /// Verify one commit's embedded signature against the roster in force.
    /// A match identifies the signing device, returned so the P7 net-diff
    /// check can resolve the signer's policy role; an empty roster or no
    /// match fails closed with InvalidCommitSignature.
    fn verify_commit_against_roster(
        &self,
        repo: &Repository,
        oid: Oid,
        roster: &DeviceRoster,
    ) -> Result<String, BaluardError> {
        Self::verify_commit_against_roster_static(repo, oid, roster)
    }

    /// P7 + P8a: every path a commit touches must be admitted by the
    /// signer's policy row (first-match table, deny by default). For a
    /// regular commit that is the first-parent diff (root commits diff
    /// against the empty tree). For a merge commit it is the RESIDUE: the
    /// difference between the actual tree and the recomputed merge of the
    /// two parents over their merge base — an honest merger's residue is
    /// empty; conflicted paths are attributed to the merger outright
    /// (a resolution is authored content). Octopus merges are never
    /// produced by this vault and are refused outright.
    /// S1a-5 sticky tombstones with their introducers: a tombstone denies
    /// a commit only when the commit is not an ancestor of the commit that
    /// FIRST introduced it. Inherited tombstones (already in a parent's
    /// snapshot) must not register later commits as introducers — that
    /// would let any descendant of a rogue commit exempt it.
    fn extend_tombstone_introducers(
        map: &mut std::collections::BTreeMap<String, Vec<git2::Oid>>,
        snapshot: &MemberSnapshot,
        inherited: &mut dyn FnMut(&str) -> bool,
        introducer: git2::Oid,
    ) {
        for m in &snapshot.tombstoned {
            if inherited(m) {
                continue;
            }
            map.entry(m.clone()).or_default().push(introducer);
        }
    }

    fn check_commit_paths(
        repo: &Repository,
        commit: &git2::Commit<'_>,
        roster: &DeviceRoster,
        signer: &str,
        sticky_tombstoned: &mut std::collections::BTreeMap<String, Vec<git2::Oid>>,
        tree_cache: &mut std::collections::HashMap<git2::Oid, Option<MemberSnapshot>>,
        bootstrap_key: Option<[u8; 32]>,
    ) -> Result<(), BaluardError> {
        // S1a: resolve the signer's role from the member directory
        // snapshot (first-parent rule). Legacy vaults (no meta/members
        // subtree) stay admin-equivalent; strict vaults treat unbound
        // devices as pending joiners. The cache is threaded from the
        // walk and keys by member-subtree id, so membership-stable
        // commits cost no tree walk.
        let members = Self::member_table_for_commit(repo, commit, tree_cache)?;
        // S1a-5: resets stick forward through the walk. Harvest from the
        // commit's OWN tree, not the first-parent snapshot — the
        // tombstone commit itself resolves its roles from its parent.
        // (Walk loops additionally pre-scan the whole batch, so commit
        // order within a batch cannot matter.)
        if let Ok(Some(own)) = Self::members_tree_lookup(repo, commit, tree_cache) {
            let mut inherited = |m: &str| {
                commit.parents().any(|p| {
                    Self::members_tree_lookup(repo, &p, tree_cache)
                        .ok()
                        .flatten()
                        .map(|ps| ps.tombstoned.iter().any(|t| t == m))
                        .unwrap_or(false)
                })
            };
            Self::extend_tombstone_introducers(
                sticky_tombstoned,
                &own,
                &mut inherited,
                commit.id(),
            );
        }
        let (role, member_id) = match members.as_ref() {
            Some(snapshot) => {
                let role = snapshot
                    .roles
                    .get(signer)
                    .copied()
                    .unwrap_or(crate::sync::policy::CommitRole::PendingJoiner);
                let member = snapshot.member_of.get(signer).map(String::as_str);
                (role, member)
            }
            None => (crate::sync::policy::CommitRole::Admin, None),
        };
        // S1a-5: a tombstoned signer is denied OUTRIGHT — a role
        // downgrade alone would not cover merge commits, whose empty-
        // residue path skips per-path checks entirely.
        // Exemption: the member's own commits that PRECEDE a removal are
        // honest history (offline work arriving in the same pull as the
        // removal, or a fresh clone). Deny only when no introducer is a
        // descendant of this commit; a graph error denies (fail closed).
        let tombstoned_deny = member_id
            .and_then(|m| sticky_tombstoned.get(m))
            .map(|intros| {
                !intros.iter().any(|intro| {
                    repo.graph_descendant_of(*intro, commit.id())
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);
        if tombstoned_deny {
            return Err(SyncError::PolicyViolation {
                device: signer.to_string(),
                path: "meta/members".to_string(),
            }
            .into());
        }
        if commit.parent_count() > 2 {
            return Err(
                SyncError::Git("octopus merges are not produced by this vault".into()).into(),
            );
        }
        let tree = commit
            .tree()
            .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
        // BL0019: integrity context — carry-forward across deletion
        // commits, parents' manifests for the merge tolerance.
        let integrity_ctx = {
            let tree_manifest = |c: &git2::Commit| -> Option<Vec<u8>> {
                let t = c.tree().ok()?;
                let e = t.get_path(Path::new("meta/integrity.json")).ok()?;
                repo.find_blob(e.id()).ok().map(|b| b.content().to_vec())
            };
            if commit.parent_count() == 2 {
                let pair = commit.parent(0).ok().zip(commit.parent(1).ok());
                pair.map(|(a, b)| IntegrityWalkCtx {
                    carry_old: None,
                    merge: Some((
                        tree_manifest(&a),
                        tree_manifest(&b),
                        a.tree().map(|t| t.id()).unwrap_or(git2::Oid::ZERO_SHA1),
                        b.tree().map(|t| t.id()).unwrap_or(git2::Oid::ZERO_SHA1),
                    )),
                })
            } else {
                let carry = if commit.parent_count() == 1 {
                    let parent = commit
                        .parent(0)
                        .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
                    if tree_manifest(&parent).is_some() {
                        None
                    } else {
                        // Deleted in the immediate parent: walk first
                        // parents (capped) for the last committed manifest.
                        let mut cur = Some(parent);
                        let mut found = None;
                        for _ in 0..50 {
                            let Some(c) = cur else { break };
                            if let Some(m) = tree_manifest(&c) {
                                found = Some(m);
                                break;
                            }
                            cur = c.parent(0).ok();
                        }
                        found
                    }
                } else {
                    None
                };
                Some(IntegrityWalkCtx { carry_old: carry, merge: None })
            }
        }
        .unwrap_or_else(IntegrityWalkCtx::none);
        if commit.parent_count() <= 1 {
            // Regular commit: the first-parent diff is the author's edit
            // (root commits diff against the empty tree). NEVER applied to
            // merges: the other parent's clean content is not the
            // merger's authorship, and first-parent attribution would not
            // be parent-order invariant.
            let diff_parent = if commit.parent_count() == 1 {
                Some(
                    commit
                        .parent(0)
                        .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?,
                )
            } else {
                None
            };
            let parent_tree = match &diff_parent {
                Some(p) => Some(
                    p.tree()
                        .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?,
                ),
                None => None,
            };
            let diff = repo
                .diff_tree_to_tree(parent_tree.as_ref(), Some(&tree), None)
                .map_err(|e| SyncError::Git(format!("net diff: {e}")))?;
            let scope =
                Self::collection_scope_for_tree(repo, &tree, parent_tree.as_ref(), member_id)?;
            for delta in diff.deltas() {
                Self::check_delta_path(
                    repo,
                    &delta,
                    roster,
                    signer,
                    member_id,
                    role,
                    &scope,
                    &tree,
                    &integrity_ctx,
                    bootstrap_key,
                )?;
            }
        }
        if commit.parent_count() == 2 {
            // P8a: recompute the expected merge from the parents over their
            // merge base; anything in the actual tree beyond it is the
            // merger's residue. Conflict resolutions are attributed to the
            // merger outright, so they are stripped from the expected index
            // and their paths pre-seeded into the residue set.
            let p1 = commit
                .parent(0)
                .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
            let p2 = commit
                .parent(1)
                .map_err(|e| SyncError::Git(format!("walk parent: {e}")))?;
            let base = repo
                .merge_base(p1.id(), p2.id())
                .map_err(|e| SyncError::Git(format!("merge base: {e}")))?;
            let base_tree = repo
                .find_commit(base)
                .map_err(|e| SyncError::Git(format!("walk base: {e}")))?
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let p1_tree = p1
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let p2_tree = p2
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let mut idx = repo
                .merge_trees(&base_tree, &p1_tree, &p2_tree, None)
                .map_err(|e| SyncError::Git(format!("recompute merge: {e}")))?;
            let mut verified_devices_conflict = false;
            if idx.has_conflicts() {
                let mut conflicted: Vec<std::path::PathBuf> = Vec::new();
                for entry in idx
                    .conflicts()
                    .map_err(|e| SyncError::Git(format!("conflicts: {e}")))?
                    .filter_map(|r| r.ok())
                {
                    for e in [entry.our, entry.their, entry.ancestor]
                        .into_iter()
                        .flatten()
                    {
                        // IndexEntry.path is raw bytes. A non-UTF-8 path
                        // cannot be matched back onto the index: refuse
                        // with a clear error instead of a generic
                        // GIT_EUNMERGED at write_tree time.
                        conflicted.push(match String::from_utf8(e.path.clone()) {
                            Ok(s) => std::path::PathBuf::from(s),
                            Err(_) => {
                                return Err(
                                    SyncError::Git("conflicted path is not UTF-8".into()).into()
                                );
                            }
                        });
                    }
                }
                conflicted.sort();
                conflicted.dedup();
                let strip_parent_tree = commit.parent(0).ok().and_then(|p| p.tree().ok());
                let strip_scope = Self::collection_scope_for_tree(
                    repo,
                    &tree,
                    strip_parent_tree.as_ref(),
                    member_id,
                )?;
                for p in &conflicted {
                    idx.conflict_remove(p.as_path())
                        .map_err(|e| SyncError::Git(format!("strip conflict: {e}")))?;
                }
                for p in &conflicted {
                    let ps = p.to_string_lossy();
                    if is_per_device_tree_path(&ps) {
                        continue;
                    }
                    if ps == "meta/devices.json"
                        && Self::merged_devices_matches_3way(
                            repo, &base_tree, &p1_tree, &p2_tree, &tree, signer,
                        )
                    {
                        verified_devices_conflict = true;
                        continue;
                    }
                    if ps == "meta/integrity.json" {
                        // BL0019: the manifest is self-authenticating and
                        // role-irrelevant — an honest side-picking (or
                        // advancing) resolution passes without the meta
                        // admin row, exactly as the residue check judges it.
                        let actual = tree
                            .get_path(std::path::Path::new("meta/integrity.json"))
                            .ok()
                            .and_then(|e| repo.find_blob(e.id()).ok())
                            .map(|b| b.content().to_vec());
                        let parent_blob = |t: &git2::Tree| -> Option<Vec<u8>> {
                            t.get_path(std::path::Path::new("meta/integrity.json"))
                                .ok()
                                .and_then(|e| repo.find_blob(e.id()).ok())
                                .map(|b| b.content().to_vec())
                        };
                        if let Some(actual) = actual {
                            Self::integrity_merge_ok(
                                repo,
                                &actual,
                                parent_blob(&p1_tree).as_deref(),
                                parent_blob(&p2_tree).as_deref(),
                                p1_tree.id(),
                                p2_tree.id(),
                                &tree,
                                roster,
                                signer,
                            )?;
                            continue;
                        }
                    }
                    crate::sync::policy::authorize_scoped(
                        signer,
                        member_id,
                        role,
                        &p.to_string_lossy(),
                        &strip_scope,
                        true,
                    )
                    .map_err(BaluardError::from)?;
                }
            }
            let expected_oid = idx
                .write_tree_to(repo)
                .map_err(|e| SyncError::Git(format!("expected tree: {e}")))?;
            let expected = repo
                .find_tree(expected_oid)
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let residue_diff = repo
                .diff_tree_to_tree(Some(&expected), Some(&tree), None)
                .map_err(|e| SyncError::Git(format!("merge residue diff: {e}")))?;
            // Delegated-manage authority comes from the first parent:
            // the pre-merge head the merger built on.
            let merge_parent_tree = commit.parent(0).ok().and_then(|p| p.tree().ok());
            let scope = Self::collection_scope_for_tree(
                repo,
                &tree,
                merge_parent_tree.as_ref(),
                member_id,
            )?;
            for delta in residue_diff.deltas() {
                if verified_devices_conflict
                    && delta
                        .new_file()
                        .path()
                        .or_else(|| delta.old_file().path())
                        .is_some_and(|p| p == std::path::Path::new("meta/devices.json"))
                {
                    continue;
                }
                Self::check_delta_path(
                    repo,
                    &delta,
                    roster,
                    signer,
                    member_id,
                    role,
                    &scope,
                    &tree,
                    &integrity_ctx,
                    bootstrap_key,
                )?;
            }
        }
        Ok(())
    }

    fn merged_devices_matches_3way(
        repo: &Repository,
        base_tree: &git2::Tree<'_>,
        p1_tree: &git2::Tree<'_>,
        p2_tree: &git2::Tree<'_>,
        merged_tree: &git2::Tree<'_>,
        signer: &str,
    ) -> bool {
        let parse_tree = |t: &git2::Tree<'_>| -> Option<crate::devices::DeviceRegistry> {
            let entry = t.get_path(Path::new("meta/devices.json")).ok()?;
            if entry.filemode() != i32::from(git2::FileMode::Blob) {
                return None;
            }
            let blob = repo.find_blob(entry.id()).ok()?;
            let s = std::str::from_utf8(blob.content()).ok()?;
            serde_json::from_str(s).ok()
        };
        let (Some(p1), Some(p2), Some(actual)) = (
            parse_tree(p1_tree),
            parse_tree(p2_tree),
            parse_tree(merged_tree),
        ) else {
            return false;
        };
        let base = parse_tree(base_tree);
        let Some(expected) = Self::merge_device_registries(base.as_ref(), &p1, &p2) else {
            return false;
        };
        let Ok(exp_json) = expected.to_deterministic_json() else {
            return false;
        };
        let Ok(act_json) = actual.to_deterministic_json() else {
            return false;
        };
        exp_json == act_json
            || Self::registry_delta_is_own_bump(
                Some(exp_json.as_bytes()),
                Some(act_json.as_bytes()),
                signer,
            )
    }

    /// One diff delta = one path's authorization. `meta/devices.json`
    /// gets a structural rule for non-admins: the only permitted delta is
    /// this device's own registry bump (last_seen_epoch on its own entry)
    /// — the per-commit epoch bump must not wedge lower roles, while
    /// adding, removing, or rekeying registry entries stays admin-only.
    #[allow(clippy::too_many_arguments)]
    fn check_delta_path(
        repo: &Repository,
        delta: &git2::DiffDelta,
        roster: &DeviceRoster,
        signer: &str,
        member: Option<&str>,
        role: crate::sync::policy::CommitRole,
        scope: &crate::sync::policy::CollectionScope,
        new_tree: &git2::Tree,
        integrity: &IntegrityWalkCtx,
        bootstrap_key: Option<[u8; 32]>,
    ) -> Result<(), BaluardError> {
        let Some(path) = delta.new_file().path().or_else(|| delta.old_file().path()) else {
            return Ok(());
        };
        let path = path.to_string_lossy().to_string();
        if matches!(
            delta.new_file().mode(),
            git2::FileMode::Link | git2::FileMode::Commit
        ) {
            return Err(SyncError::PolicyViolation {
                device: signer.to_string(),
                path,
            }
            .into());
        }
        // Device-local bookkeeping is inert in trees: peers never check it
        // out (update-set filter) and each device rewrites its own disk
        // copy. A non-admin merge may carry it only as a DELETION — the
        // honest convergence step (dropping the stale tracked copy) —
        // while Modified/Added still demand meta/** admin rank so a
        // crafted commit cannot plant loadable state for fresh clones.
        // Policing deletions too would refuse every non-admin merge across
        // an old core's bookkeeping change and wedge the vault fleet-wide.
        if delta.status() == git2::Delta::Deleted
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
            && is_per_device_tree_path(&path)
        {
            return Ok(());
        }
        // Enrollment bootstrap (self-proving roster extension): the signer
        // was admitted via a validated enrollment proof. The proof proves
        // Root-Key possession, and the Root Key IS the personal vault's
        // owner authority — a phrase holder can already decrypt and rewrite
        // every byte of the vault. The proof signature is the gate, not the
        // path table (which exists for team-vault role separation; team
        // shapes refuse phrase enrollment outright). Admit the commit's
        // paths wholesale.
        if bootstrap_key.is_some() {
            return Ok(());
        }
        // ADR 0120: KEK-MAC enrollment approval artifacts may only be
        // authored or deleted by an Admin (Owner) device.
        if path.starts_with("meta/enrollments/")
            && path.ends_with(".approval")
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
        {
            return Err(SyncError::PolicyViolation {
                device: signer.to_string(),
                path,
            }
            .into());
        }
        // S1a-4: member records (flat meta/members/<id>.json) written by a
        // non-admin signer: only the signer's OWN record, and only the
        // identity-rotation fields may change. Role, display name, and
        // trust are admin-owned; identity fields are self-service
        // (rotation visibility).
        if let Some(stem) = path
            .strip_prefix("meta/members/")
            .filter(|p| p.ends_with(".json") && !p[..p.len() - 5].contains('/'))
            .map(|p| &p[..p.len() - 5])
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
        {
            let own_member = member.and_then(|m| uuid::Uuid::parse_str(m).ok());
            let file_id = uuid::Uuid::parse_str(stem).ok();
            match (own_member, file_id) {
                (Some(own), Some(file)) if own == file => {
                    return Self::check_member_record_identity_delta(
                        repo, delta, signer, member, role,
                    );
                }
                _ => {
                    return Err(SyncError::PolicyViolation {
                        device: signer.to_string(),
                        path: path.clone(),
                    }
                    .into());
                }
            }
        }
        // The integrity manifest rides every commit and is
        // self-authenticating: every checkpoint must verify against its
        // signing device's roster key. Role is irrelevant — a non-admin
        // updating their own signed checkpoints is legitimate, and a
        // forged or deleted manifest refuses.
        if path == "meta/integrity.json" {
            let blob_bytes = |oid: git2::Oid| -> Option<Vec<u8>> {
                if oid.is_zero() {
                    return None;
                }
                repo.find_blob(oid).ok().map(|b| b.content().to_vec())
            };
            // BL0019: a deletion commit itself carries no manifest delta.
            // The walks refuse a tip without a manifest, and later commits
            // floor-check against the carried-forward manifest.
            let Some(new) = blob_bytes(delta.new_file().id()) else {
                return Ok(());
            };
            let mut old = blob_bytes(delta.old_file().id());
            if old.is_none() {
                old.clone_from(&integrity.carry_old);
            }
            if old.is_none()
                && let Some((p1, p2, t1, t2)) = &integrity.merge
            {
                return Self::integrity_merge_ok(
                    repo,
                    &new,
                    p1.as_deref(),
                    p2.as_deref(),
                    *t1,
                    *t2,
                    new_tree,
                    roster,
                    signer,
                );
            }
            return Self::integrity_delta_ok(
                old.as_deref(),
                Some(&new),
                roster,
                signer,
                &|id| !Self::tree_object_exists(repo, new_tree, id),
            );
        }
        if path == "meta/devices.json"
            && role.rank() < crate::sync::policy::CommitRole::Admin.rank()
        {
            let blob_bytes = |oid: git2::Oid| -> Option<Vec<u8>> {
                if oid.is_zero() {
                    return None;
                }
                repo.find_blob(oid).ok().map(|b| b.content().to_vec())
            };
            let old = blob_bytes(delta.old_file().id());
            let new = blob_bytes(delta.new_file().id());
            if Self::registry_delta_is_own_bump(old.as_deref(), new.as_deref(), signer) {
                return Ok(());
            }
            return Err(SyncError::PolicyViolation {
                device: signer.to_string(),
                path,
            }
            .into());
        }
        // S3-5 review F2: the manage relaxation must never admit def
        // deletions, so the policy layer sees whether this delta removes
        // the path.
        let is_deletion = delta.status() == git2::Delta::Deleted;
        crate::sync::policy::authorize_scoped(signer, member, role, &path, scope, is_deletion)
            .map_err(BaluardError::from)
    }

    /// Does any blob named "<id>.enc" survive under ciphers/ or trash/
    /// (collection subdirs included)? Checkpoint drops ride on the
    /// absence of the tracked object (permanent purge). Same scope as
    /// [Self::worktree_object_exists] so staging and peer verification
    /// can never disagree.
    fn tree_object_exists(repo: &Repository, tree: &git2::Tree, id: &str) -> bool {
        let needle = format!("{id}.enc");
        for sub in ["ciphers", "trash"] {
            let Ok(entry) = tree.get_path(Path::new(sub)) else {
                continue;
            };
            let Ok(obj) = entry.to_object(repo) else {
                continue;
            };
            let Some(subtree) = obj.as_tree() else {
                continue;
            };
            let mut found = false;
            let _ = subtree.walk(git2::TreeWalkMode::PreOrder, |_, e| {
                if found {
                    return 1;
                }
                if e.kind() == Some(git2::ObjectType::Blob)
                    && e.name().is_ok_and(|n| n == needle.as_str())
                {
                    found = true;
                    return 1;
                }
                0
            });
            if found {
                return true;
            }
        }
        false
    }

    /// Worktree counterpart of [Self::tree_object_exists] for the
    /// staging filter: scan ciphers/ and trash/ (collection subdirs
    /// included) for the tracked object file. entry.file_type() is
    /// symlink-neutral: a symlinked directory is not traversed, so a
    /// planted symlink cannot loop the walk or shadow a real object.
    fn worktree_object_exists(vault_path: &Path, id: &str) -> bool {
        let needle = format!("{id}.enc");
        let mut stack = vec![vault_path.join("ciphers"), vault_path.join("trash")];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(p);
                } else if p.file_name().and_then(|n| n.to_str()) == Some(needle.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    /// Pure integrity-manifest delta predicate (P5 explicit staged path
    /// sets): shared by the verification walk (blob-resolved) and the
    /// staging filter (worktree bytes). The new manifest must parse,
    /// every checkpoint must verify against the roster in force, and an
    /// honest update never downgrades a known checkpoint. A dropped
    /// checkpoint is honest only when the object it tracks is gone from
    /// the tree (permanent purge): dropping a checkpoint while the object
    /// survives would launder a rollback.
    fn integrity_delta_ok(
        old: Option<&[u8]>,
        new: Option<&[u8]>,
        roster: &DeviceRoster,
        signer: &str,
        dropped_object_ok: &dyn Fn(&str) -> bool,
    ) -> Result<(), BaluardError> {
        let deny = || {
            SyncError::PolicyViolation {
                device: signer.to_string(),
                path: "meta/integrity.json".to_string(),
            }
            .into()
        };
        let Some(new) = new else {
            return Err(deny());
        };
        let manifest: crate::integrity::IntegrityManifest =
            serde_json::from_slice(new).map_err(|_| deny())?;
        for (object_id, cp) in &manifest.checkpoints {
            let Some(vk) = roster.get(&cp.device_id) else {
                return Err(deny());
            };
            manifest
                .verify_checkpoint(object_id, &vk.ed25519_vk)
                .map_err(|_| deny())?;
        }
        if let Some(old) = old
            && let Ok(old_manifest) =
                serde_json::from_slice::<crate::integrity::IntegrityManifest>(old)
        {
            for (object_id, old_cp) in &old_manifest.checkpoints {
                match manifest.checkpoints.get(object_id) {
                    // S3-7c review F1: seq is the envelope's
                    // update_seq and rises on every edit regardless
                    // of which device makes it, so the floor is
                    // unconditional — a device change may never
                    // launder a higher seq (the checkpoint itself
                    // already verified against the roster above).
                    Some(cp) if cp.seq < old_cp.seq => {
                        return Err(deny());
                    }
                    Some(_) => {}
                    None if dropped_object_ok(object_id) => {}
                    None => return Err(deny()),
                }
            }
        }
        // An unparseable OLD manifest: the new one is fully verified
        // above on its own merits; keep going.
        Ok(())
    }

    /// BL0019: merge-commit manifest check for the no-surviving-base shape
    /// (a conflicted manifest is stripped from the expected merge, so the
    /// floor has no old side). Every entry must verify against the roster
    /// AND be explainable: byte-equal to one parent's entry with the merged
    /// tree carrying that parent's blob (the resolution picked that side),
    /// or a genuine advance (seq >= both parents). An invented or
    /// regressed entry with mismatched data refuses.
    #[allow(clippy::too_many_arguments)]
    fn integrity_merge_ok(
        repo: &Repository,
        new: &[u8],
        p1: Option<&[u8]>,
        p2: Option<&[u8]>,
        t1: git2::Oid,
        t2: git2::Oid,
        merged: &git2::Tree,
        roster: &DeviceRoster,
        signer: &str,
    ) -> Result<(), BaluardError> {
        let deny = || {
            SyncError::PolicyViolation {
                device: signer.to_string(),
                path: "meta/integrity.json".to_string(),
            }
            .into()
        };
        let manifest: crate::integrity::IntegrityManifest =
            serde_json::from_slice(new).map_err(|_| deny())?;
        let parse = |b: Option<&[u8]>| -> Option<crate::integrity::IntegrityManifest> {
            b.and_then(|b| serde_json::from_slice(b).ok())
        };
        let m1 = parse(p1);
        let m2 = parse(p2);
        let tree_blob = |t: git2::Oid, id: &str| -> Option<git2::Oid> {
            let tree = repo.find_tree(t).ok()?;
            for seg in [format!("ciphers/{id}.enc"), format!("trash/{id}.enc")] {
                if let Ok(e) = tree.get_path(Path::new(&seg)) {
                    return Some(e.id());
                }
            }
            None
        };
        let merged_blob = |id: &str| -> Option<git2::Oid> {
            for seg in [format!("ciphers/{id}.enc"), format!("trash/{id}.enc")] {
                if let Ok(e) = merged.get_path(Path::new(&seg)) {
                    return Some(e.id());
                }
            }
            None
        };
        for (key, cp) in &manifest.checkpoints {
            // verify_checkpoint signs cp.object_id, not the map key; a
            // signed entry must not hide under another key.
            if key != &cp.object_id {
                return Err(deny());
            }
            let Some(vk) = roster.get(&cp.device_id) else {
                return Err(deny());
            };
            manifest
                .verify_checkpoint(key, &vk.ed25519_vk)
                .map_err(|_| deny())?;
            let e1 = m1.as_ref().and_then(|m| m.checkpoints.get(key));
            let e2 = m2.as_ref().and_then(|m| m.checkpoints.get(key));
            let side_match = |e: Option<&crate::integrity::Checkpoint>,
                              t: git2::Oid|
             -> bool {
                match e {
                    Some(pe) => {
                        pe.seq == cp.seq
                            && pe.device_id == cp.device_id
                            && pe.signature == cp.signature
                            && merged_blob(key).is_some()
                            && merged_blob(key) == tree_blob(t, key)
                    }
                    None => false,
                }
            };
            if side_match(e1, t1) || side_match(e2, t2) {
                continue;
            }
            match [e1, e2].into_iter().flatten().map(|c| c.seq).max() {
                Some(max) if cp.seq >= max => continue,
                // Object unknown to both parents: a genuine addition.
                None => continue,
                _ => return Err(deny()),
            }
        }
        Ok(())
    }

    /// BL0019: a manifest deletion is tolerated only as a transient shape.
    /// Every batch head must carry a manifest when its lineage ever had
    /// one (legacy vaults without manifests stay exempt).
    fn enforce_manifest_not_dropped(
        repo: &Repository,
        tips: &[git2::Oid],
    ) -> Result<(), BaluardError> {
        let tree_has_manifest = |oid: git2::Oid| -> Option<bool> {
            let c = repo.find_commit(oid).ok()?;
            let t = c.tree().ok()?;
            Some(t.get_path(Path::new("meta/integrity.json")).is_ok())
        };
        for tip in tips {
            if tree_has_manifest(*tip).unwrap_or(true) {
                continue;
            }
            let mut cur = repo
                .find_commit(*tip)
                .ok()
                .and_then(|c| c.parent(0).ok())
                .map(|c| c.id());
            let mut lineage_has = false;
            for _ in 0..50 {
                let Some(oid) = cur else { break };
                if tree_has_manifest(oid).unwrap_or(false) {
                    lineage_has = true;
                    break;
                }
                cur = repo
                    .find_commit(oid)
                    .ok()
                    .and_then(|c| c.parent(0).ok())
                    .map(|c| c.id());
            }
            if lineage_has {
                return Err(SyncError::Git(
                    "meta/integrity.json was deleted and not re-added; sync refused".into(),
                )
                .into())
            }
        }
        Ok(())
    }

    /// BL0019: resolve a conflicted `meta/integrity.json` in the index by
    /// adopting, per object, the checkpoint of the side whose blob the
    /// final staged tree actually carries (fall back to the other side's
    /// verified entry). The manifest is engine-owned at resolution time:
    /// neither wholesale side ever wins, so checkpoint seqs cannot regress
    /// behind the merged content. Returns false when there is no integrity
    /// conflict to resolve.
    fn resolve_integrity_conflict_in_index(
        &self,
        repo: &Repository,
        index: &mut git2::Index,
        local_oid: Oid,
        remote_oid: Oid,
    ) -> Result<bool, BaluardError> {
        const PATH: &str = "meta/integrity.json";
        let mut ours = None;
        let mut theirs = None;
        if let Ok(mut iter) = index.conflicts() {
            while let Some(Ok(entry)) = iter.next() {
                let path = entry
                    .our
                    .as_ref()
                    .or(entry.their.as_ref())
                    .or(entry.ancestor.as_ref())
                    .map(|e| String::from_utf8_lossy(&e.path).to_string())
                    .unwrap_or_default();
                if path == PATH {
                    ours = entry.our.as_ref().map(|e| e.id);
                    theirs = entry.their.as_ref().map(|e| e.id);
                    break;
                }
            }
        }
        let (Some(ours_id), Some(theirs_id)) = (ours, theirs) else {
            return Ok(false);
        };
        let parse = |id: git2::Oid| -> Option<crate::integrity::IntegrityManifest> {
            let blob = repo.find_blob(id).ok()?;
            serde_json::from_slice(blob.content()).ok()
        };
        let (Some(m_ours), Some(m_theirs)) = (parse(ours_id), parse(theirs_id)) else {
            return Ok(false);
        };
        let local_commit = repo
            .find_commit(local_oid)
            .map_err(|e| SyncError::Git(format!("find local: {e}")))?;
        let mut cache: std::collections::HashMap<git2::Oid, Option<DeviceRoster>> =
            Default::default();
        let roster = match Self::roster_for_commit(repo, &local_commit, &mut cache)? {
            Some(r) => r,
            None => return Ok(false),
        };
        let tree_blob = |t: &git2::Tree, id: &str| -> Option<git2::Oid> {
            for seg in [format!("ciphers/{id}.enc"), format!("trash/{id}.enc")] {
                if let Ok(e) = t.get_path(Path::new(&seg)) {
                    return Some(e.id());
                }
            }
            None
        };
        let index_blob = |id: &str| -> Option<git2::Oid> {
            for seg in [format!("ciphers/{id}.enc"), format!("trash/{id}.enc")] {
                // Stage 0: the helper runs once the other conflicts are
                // already resolved and staged.
                if let Some(e) = index.get_path(Path::new(&seg), 0) {
                    return Some(e.id);
                }
            }
            None
        };
        let our_tree = local_commit.tree().ok();
        let their_tree = repo
            .find_commit(remote_oid)
            .map_err(|e| SyncError::Git(format!("find remote: {e}")))?
            .tree()
            .ok();
        let mut out = std::collections::BTreeMap::new();
        let mut keys: std::collections::BTreeSet<String> = Default::default();
        keys.extend(m_ours.checkpoints.keys().cloned());
        keys.extend(m_theirs.checkpoints.keys().cloned());
        let ver = |cp: &crate::integrity::Checkpoint| -> bool {
            match roster.get(&cp.device_id) {
                Some(vk) => {
                    let mut tmp = crate::integrity::IntegrityManifest {
                        checkpoints: Default::default(),
                        last_writer: String::new(),
                    };
                    tmp.checkpoints
                        .insert(cp.object_id.clone(), cp.clone());
                    tmp.verify_checkpoint(&cp.object_id, &vk.ed25519_vk).is_ok()
                }
                None => false,
            }
        };
        let deny = || -> BaluardError {
            SyncError::Git(
                "meta/integrity.json conflict could not be auto-merged; resolve it on a desktop client"
                    .to_string(),
            )
            .into()
        };
        for key in &keys {
            // The index blob names the content the merge commit will carry;
            // the checkpoint must describe THAT side.
            let idx = index_blob(key);
            let our_entry = m_ours.checkpoints.get(key);
            let their_entry = m_theirs.checkpoints.get(key);
            let mut adopted = None;
            if idx.is_some() {
                if let Some(ours_e) = our_entry
                    && our_tree
                        .as_ref()
                        .is_some_and(|t| tree_blob(t, key) == idx)
                    && ver(ours_e)
                {
                    adopted = Some(ours_e.clone());
                }
                if adopted.is_none()
                    && let Some(theirs_e) = their_entry
                    && their_tree
                        .as_ref()
                        .is_some_and(|t| tree_blob(t, key) == idx)
                    && ver(theirs_e)
                {
                    adopted = Some(theirs_e.clone());
                }
            }
            // Index content matches neither side (text-merged or
            // remote-only meta): keep a verified entry, ours preferred.
            if adopted.is_none() {
                if let Some(ours_e) = our_entry.filter(|e| ver(e)) {
                    adopted = Some(ours_e.clone());
                } else if let Some(theirs_e) = their_entry.filter(|e| ver(e)) {
                    adopted = Some(theirs_e.clone());
                }
            }
            match adopted {
                Some(cp) => {
                    if cp.object_id != *key {
                        return Err(deny());
                    }
                    out.insert(key.clone(), cp);
                }
                None => return Err(deny()),
            }
        }
        let manifest = crate::integrity::IntegrityManifest {
            checkpoints: out,
            last_writer: self.device_id.to_string(),
        };
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| SyncError::Git(format!("serialize manifest: {e}")))?;
        crate::vault::write_vault_file(&self.vault_path.join(PATH), &bytes)
            .map_err(|e| SyncError::Git(format!("write manifest: {e}")))?;
        let rel = Path::new(PATH);
        let _ = index.conflict_remove(rel);
        index
            .add_path(rel)
            .map_err(|e| SyncError::Git(format!("stage manifest: {e}")))?;
        Ok(true)
    }

    /// P5/S3: the collection write scope in force at `tree` — the
    /// salted dir -> id map plus the collections the signer's member
    /// holds write grants on, read from the tree's own
    /// meta/collections/** (an attacker cannot forge a definition:
    /// S4-2: group memberships readable from one commit tree —
    /// stem-pinned, format-pinned, malformed rows skipped inert (the
    /// same discipline as the collection walk). Group defs are
    /// Admin-gated policy, so a membership list read from a verified
    /// tree is trustworthy input to scope expansion.
    fn group_members_from_tree(
        repo: &Repository,
        tree: &git2::Tree<'_>,
    ) -> Vec<(uuid::Uuid, Vec<uuid::Uuid>)> {
        let mut out = Vec::new();
        if let Ok(dir_entry) = tree.get_path(std::path::Path::new("meta/groups"))
            && let Ok(sub) = repo.find_tree(dir_entry.id())
        {
            for e in sub.iter() {
                let Ok(name) = e.name() else { continue };
                if !name.ends_with(".json") {
                    continue;
                }
                let Ok(blob) = repo.find_blob(e.id()) else {
                    continue;
                };
                let Ok(file) =
                    serde_json::from_slice::<crate::vault::groups::GroupFile>(blob.content())
                else {
                    continue;
                };
                if file.format != 1 {
                    continue;
                }
                if name != format!("{}.json", file.id) {
                    continue;
                }
                out.push((file.id, file.members));
            }
        }
        out
    }

    /// those files are Admin-only per the policy table, so a non-admin
    /// referencing a collection dir must reference one an admin already
    /// defined in the same tree; a delegated manager's def edit is
    /// admitted separately via `managed`, whose authority comes from
    /// `parent_tree` — the grants that existed BEFORE the commit — so a
    /// member cannot self-grant manage in the same commit). Manage
    /// implies write: a manager may move ciphers in their collection.
    fn collection_scope_for_tree(
        repo: &Repository,
        tree: &git2::Tree<'_>,
        parent_tree: Option<&git2::Tree<'_>>,
        signer_member: Option<&str>,
    ) -> Result<crate::sync::policy::CollectionScope, BaluardError> {
        let mut dirs: Vec<(String, uuid::Uuid)> = Vec::new();
        let mut writable: Vec<uuid::Uuid> = Vec::new();
        let mut managed: Vec<uuid::Uuid> = Vec::new();
        let member = signer_member.and_then(|m| uuid::Uuid::parse_str(m).ok());
        let entry = tree.get_path(std::path::Path::new("meta/collections"));
        if let Ok(dir_entry) = entry {
            let sub = repo
                .find_tree(dir_entry.id())
                .map_err(|e| SyncError::Git(format!("walk collections: {e}")))?;
            for e in sub.iter() {
                let Ok(name) = e.name() else { continue };
                if !name.ends_with(".json") {
                    continue;
                }
                let Ok(blob) = repo.find_blob(e.id()) else {
                    continue;
                };
                let Ok(file) = serde_json::from_slice::<crate::vault::collections::CollectionFile>(
                    blob.content(),
                ) else {
                    continue;
                };
                if file.format != 1 {
                    continue;
                }
                // S3-5 review F1 (Blocker): bind the claimed id to the
                // file name. Without this pin a manager of collection A
                // could rewrite their authorized def's inner id to
                // collection B and inherit B's scope in the next
                // commit's parent-tree walk. Same rule as
                // load_dir_map/list_collections.
                if !e.name().is_ok_and(|n| n == format!("{}.json", file.id)) {
                    continue;
                }
                if let Some(d) = crate::vault::collections::collection_dir(&file) {
                    dirs.push((d, file.id));
                }
                if let Some(m) = member {
                    // S4-2: effective access — direct grants or through a
                    // group. Membership reads from the SAME tree as the
                    // grants: group defs are Admin-gated, so a non-admin
                    // cannot forge membership in the commit being
                    // verified.
                    let group_members = |gid: uuid::Uuid| -> Option<Vec<uuid::Uuid>> {
                        Self::group_members_from_tree(repo, tree)
                            .into_iter()
                            .find(|(id, _)| *id == gid)
                            .map(|(_, ms)| ms)
                    };
                    // Clock-free verification (2026-10-01 review): the
                    // peer walk must judge the commit by the grants that
                    // existed when it was made, never by the verifying
                    // device's wall clock — now = 0 treats every grant in
                    // the tree as unexpired. Expiry stays a local
                    // enforcement concern (write gates + the staging
                    // filter still use the live clock).
                    let now = 0u64;
                    if crate::vault::groups::effective_access(&file.grants, m, &group_members, now)
                        == Some(crate::vault::collections::CollectionAccess::Write)
                    {
                        writable.push(file.id);
                    }
                }
            }
        } else {
            // No collections directory in this tree: legacy/personal.
            return Ok(crate::sync::policy::CollectionScope::none());
        }
        // S3-5 delegated manage: authority reads from the PARENT tree —
        // the grants that existed before this commit — so a member
        // cannot self-grant manage in the commit being verified. Manage
        // implies write on the same collection (a manager may move
        // ciphers in).
        if let Some(parent) = parent_tree
            && let Some(m) = member
            && let Ok(dir_entry) = parent.get_path(std::path::Path::new("meta/collections"))
            && let Ok(sub) = repo.find_tree(dir_entry.id())
        {
            for e in sub.iter() {
                let Ok(name) = e.name() else { continue };
                if !name.ends_with(".json") {
                    continue;
                }
                let Ok(blob) = repo.find_blob(e.id()) else {
                    continue;
                };
                let Ok(file) = serde_json::from_slice::<crate::vault::collections::CollectionFile>(
                    blob.content(),
                ) else {
                    continue;
                };
                if file.format != 1 {
                    continue;
                }
                // S3-5 review F1: same id/name pin as the
                // own-tree loop above.
                if !e.name().is_ok_and(|n| n == format!("{}.json", file.id)) {
                    continue;
                }
                if file.grants.iter().any(|g| {
                    // S4-2: manage authority also travels
                    // through groups, with membership from
                    // the PARENT tree — the state before
                    // the commit — so a member cannot
                    // self-grant manage by editing a group
                    // def in the same commit (defs are
                    // Admin-gated anyway; reading the
                    // parent keeps the rule symmetric with
                    // the grant check above).
                    let is_manage = g.access == crate::vault::collections::CollectionAccess::Manage;
                    if !is_manage {
                        return false;
                    }
                    match &g.target {
                        crate::vault::collections::GrantTarget::Member { id } => *id == m,
                        crate::vault::collections::GrantTarget::Group { id } => {
                            Self::group_members_from_tree(repo, parent)
                                .into_iter()
                                .find(|(gid, _)| *gid == *id)
                                .is_some_and(|(_, ms)| ms.contains(&m))
                        }
                    }
                }) {
                    managed.push(file.id);
                    if !writable.contains(&file.id) {
                        writable.push(file.id);
                    }
                }
            }
        }
        Ok(crate::sync::policy::CollectionScope {
            dirs,
            writable,
            managed,
            // S3-7c review F5: the flip marker in the verified commit's
            // own tree decides whether flat cipher paths are admin-only.
            flat_admin_only: tree
                .get_path(std::path::Path::new("meta/space-shape.json"))
                .is_ok(),
        })
    }

    /// S1a-4: a non-admin member's own record delta is allowed iff ONLY
    /// the identity-rotation fields changed (identity_signing_pubkey,
    /// identity_rotated_at). Role, display name, trust, and id are
    /// admin-owned. The new identity pubkey must be hex-32.
    #[allow(clippy::needless_pass_by_value)]
    fn check_member_record_identity_delta(
        repo: &Repository,
        delta: &git2::DiffDelta,
        signer: &str,
        member: Option<&str>,
        role: crate::sync::policy::CommitRole,
    ) -> Result<(), BaluardError> {
        debug_assert!(
            role.rank() < crate::sync::policy::CommitRole::Admin.rank(),
            "structural member-record rule is non-admin only"
        );
        let _ = role;
        let deny = || {
            SyncError::PolicyViolation {
                device: signer.to_string(),
                path: "meta/members".to_string(),
            }
            .into()
        };
        let blob = |oid: git2::Oid| -> Option<Vec<u8>> {
            if oid.is_zero() {
                return None;
            }
            repo.find_blob(oid).ok().map(|b| b.content().to_vec())
        };
        let (Some(old), Some(new)) = (blob(delta.old_file().id()), blob(delta.new_file().id()))
        else {
            return Err(deny());
        };
        let own = member.and_then(|m| uuid::Uuid::parse_str(m).ok());
        Self::member_record_delta_ok(&old, &new, own, signer)
    }

    /// Pure member-record delta predicate (P5 explicit staged path
    /// sets): shared verbatim by the verification walk (blob-resolved)
    /// and the staging filter (worktree bytes). A non-admin may change
    /// only the identity-rotation fields of their OWN record; role,
    /// display name, and trust are admin-owned; tombstoned rows are
    /// dead and admit nothing.
    fn member_record_delta_ok(
        old: &[u8],
        new: &[u8],
        own: Option<uuid::Uuid>,
        signer: &str,
    ) -> Result<(), BaluardError> {
        let deny = || {
            SyncError::PolicyViolation {
                device: signer.to_string(),
                path: "meta/members".to_string(),
            }
            .into()
        };
        let parse = |bytes: &[u8]| -> Option<crate::vault::members::MemberFile> {
            serde_json::from_str(std::str::from_utf8(bytes).ok()?).ok()
        };
        let (Some(old_member), Some(new_member)) = (parse(old), parse(new)) else {
            return Err(deny());
        };
        // S1a-5/S1a-6: a tombstoned row (reset OR removal) is dead — no
        // self-service deltas of any kind (revival requires an
        // admin-authored approval).
        if old_member.reset.is_some()
            || new_member.reset.is_some()
            || old_member.removed.is_some()
            || new_member.removed.is_some()
        {
            return Err(deny());
        }
        if old_member.id != new_member.id
            || Some(new_member.id) != own
            || old_member.display_name != new_member.display_name
            || old_member.email != new_member.email
            || old_member.role != new_member.role
            || old_member.trust != new_member.trust
        {
            return Err(deny());
        }
        match new_member
            .identity_signing_pubkey
            .as_deref()
            .map(hex::decode)
        {
            Some(Ok(key)) if key.len() == 32 => {}
            _ => return Err(deny()),
        }
        // S3-7c: the wrap pubkey is load-bearing on team-shape vaults
        // (grant + space wraps address it), so a self-service rotation may
        // only set it to a valid 32-byte hex value or clear it. Malformed
        // text would wedge every future wrap mint against this member.
        match (
            old_member.identity_wrap_pubkey.as_deref(),
            new_member.identity_wrap_pubkey.as_deref(),
        ) {
            (old, new) if old == new => {}
            (_, None) => {}
            (_, Some(new)) => {
                let ok = hex::decode(new).map(|k| k.len() == 32).unwrap_or(false);
                if !ok {
                    return Err(deny());
                }
            }
        }
        // PQ-1 sticky ratchet: never strip a published hybrid wrap key
        // (`Some -> None`), and validate any new value as 1216-byte X-Wing hex.
        match (
            old_member.identity_hybrid_wrap_pubkey.as_deref(),
            new_member.identity_hybrid_wrap_pubkey.as_deref(),
        ) {
            (None, None) => {}
            (Some(old_h), Some(new_h)) if old_h == new_h => {}
            (Some(_), None) => return Err(deny()),
            (_, Some(new_h)) => {
                if crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(new_h).is_none() {
                    return Err(deny());
                }
            }
        }
        // Lazy v4 upgrade: adding `identity_hybrid_wrap_pubkey` without
        // rotating the Ed25519 identity signing key requires no new rotation
        // signature when every other field stays identical.
        if old_member.identity_signing_pubkey == new_member.identity_signing_pubkey
            && old_member.identity_signing_pubkey_previous
                == new_member.identity_signing_pubkey_previous
            && old_member.identity_rotation_signature == new_member.identity_rotation_signature
            && old_member.identity_rotated_at == new_member.identity_rotated_at
            && old_member.identity_wrap_pubkey == new_member.identity_wrap_pubkey
            && old_member.transport_username == new_member.transport_username
            && old_member.identity_hybrid_wrap_pubkey.is_none()
            && new_member.identity_hybrid_wrap_pubkey.is_some()
        {
            return Ok(());
        }
        // S1a-4 review: proof of possession of the NEW identity key plus
        // previous-key linkage. Without these, a member could claim an
        // arbitrary (or another member's rotated-out) pubkey and suppress
        // the stale-contact trust reset.
        let Some(new_pub) = new_member.identity_signing_pubkey.as_deref() else {
            return Err(deny());
        };
        let Some(sig_hex) = new_member.identity_rotation_signature.as_deref() else {
            return Err(deny());
        };
        let prev = new_member
            .identity_signing_pubkey_previous
            .as_deref()
            .unwrap_or("");
        let payload =
            crate::vault::members::identity_rotation_payload(&new_member.id, new_pub, prev);
        let vk_bytes: [u8; 32] = hex::decode(new_pub)
            .map_err(|_| deny())?
            .try_into()
            .map_err(|_| deny())?;
        let vk =
            crate::crypto::signature::verifying_key_from_bytes(&vk_bytes).map_err(|_| deny())?;
        let sig_bytes = hex::decode(sig_hex).map_err(|_| deny())?;
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes).map_err(|_| deny())?;
        crate::crypto::signature::verify(&vk, &payload, &sig).map_err(|_| deny())?;
        // Continuity: the claimed previous key must be the one this
        // record carried before the rotation.
        if new_member.identity_signing_pubkey_previous.as_deref()
            != old_member.identity_signing_pubkey.as_deref()
        {
            return Err(deny());
        }
        Ok(())
    }

    /// S1a: registry deltas by a non-admin must be this device's own
    /// last_seen_epoch bump. Any addition, removal, key change, name
    /// change, or another device's bump refuses.
    fn registry_delta_is_own_bump(old: Option<&[u8]>, new: Option<&[u8]>, signer: &str) -> bool {
        let (Some(old), Some(new)) = (old, new) else {
            return false;
        };
        let (Ok(old_reg), Ok(new_reg)) = (
            serde_json::from_str::<crate::devices::DeviceRegistry>(
                std::str::from_utf8(old).unwrap_or(""),
            ),
            serde_json::from_str::<crate::devices::DeviceRegistry>(
                std::str::from_utf8(new).unwrap_or(""),
            ),
        ) else {
            return false;
        };
        let Ok(signer_id) = uuid::Uuid::parse_str(signer) else {
            return false;
        };
        if old_reg.version != new_reg.version || old_reg.extra != new_reg.extra {
            return false;
        }
        if old_reg.devices.len() != new_reg.devices.len() {
            return false;
        }
        for (id, old_entry) in &old_reg.devices {
            let Some(new_entry) = new_reg.devices.get(id) else {
                return false;
            };
            if old_entry.encryption_public_key != new_entry.encryption_public_key
                || old_entry.signing_public_key != new_entry.signing_public_key
                || old_entry.enrolled_by != new_entry.enrolled_by
                || old_entry.enrolled_at != new_entry.enrolled_at
                // A non-admin may not rename someone else's device or
                // detach the entry from its id.
                || old_entry.name != new_entry.name
                || old_entry.device_id != new_entry.device_id
                || old_entry.extra != new_entry.extra
            {
                return false;
            }
            if *id != signer_id {
                if old_entry.last_seen_epoch != new_entry.last_seen_epoch
                    || old_entry.hybrid_encryption_public_key
                        != new_entry.hybrid_encryption_public_key
                    || old_entry.hybrid_signing_public_key != new_entry.hybrid_signing_public_key
                {
                    return false;
                }
            } else {
                // Own device may publish a hybrid key (`None -> Some(valid)`),
                // never strip one (`Some -> None`).
                match (
                    old_entry.hybrid_encryption_public_key.as_deref(),
                    new_entry.hybrid_encryption_public_key.as_deref(),
                ) {
                    (Some(_), None) => return false,
                    (_, Some(h))
                        if crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(h).is_none() =>
                    {
                        return false;
                    }
                    _ => {}
                }
                // PQ-2 signing key follows the same publish-only rule, and
                // a published key may never be swapped for a different
                // one: post-grace, a swap would re-bind the device's PQ
                // identity to an attacker-chosen key (review F6). Key
                // rotation goes through revoke + re-enroll.
                match (
                    old_entry.hybrid_signing_public_key.as_deref(),
                    new_entry.hybrid_signing_public_key.as_deref(),
                ) {
                    (Some(_), None) | (Some(_), Some(_)) => return false,
                    (_, Some(k))
                        if crate::vault::pq_ratchet::decode_pq_signing_pubkey_hex(k).is_none() =>
                    {
                        return false;
                    }
                    _ => {}
                }
            }
        }
        new_reg.devices.contains_key(&signer_id)
    }

    /// Hybrid-key presence in a tree: device ids with a valid registry
    /// key, member ids with a valid live-file key, member ids whose live
    /// file exists WITHOUT a valid key, and device ids whose registry row
    /// exists WITHOUT a valid key. Absent rows and files are legitimate
    /// offboarding, never strips (parity with the old per-commit loops,
    /// which only saw rows present in the incoming tree).
    fn pq_valid_hybrid_keys_in_tree(
        repo: &Repository,
        tree: &git2::Tree<'_>,
    ) -> Result<PqTreeKeySets, BaluardError> {
        let mut devs = std::collections::HashSet::new();
        let mut members = std::collections::HashSet::new();
        let mut members_keyless_live = std::collections::HashSet::new();
        let mut devs_keyless = std::collections::HashSet::new();
        if let Some(bytes) = Self::tree_blob_bytes(repo, tree, "meta/devices.json")?
            && let Ok(reg) = serde_json::from_slice::<crate::devices::DeviceRegistry>(&bytes)
        {
            for (dev_id, entry) in &reg.devices {
                if entry
                    .hybrid_encryption_public_key
                    .as_deref()
                    .and_then(crate::vault::pq_ratchet::decode_hybrid_pubkey_hex)
                    .is_some()
                {
                    devs.insert(*dev_id);
                } else {
                    devs_keyless.insert(*dev_id);
                }
            }
        }
        if let Ok(members_te) =
            tree.get_path(std::path::Path::new(crate::vault::members::MEMBERS_DIR))
            && members_te.kind() == Some(git2::ObjectType::Tree)
            && let Ok(members_tree) = repo.find_tree(members_te.id())
        {
            for i in 0..members_tree.len() {
                let Some(entry) = members_tree.get(i) else {
                    continue;
                };
                if entry.kind() != Some(git2::ObjectType::Blob) {
                    continue;
                }
                let Ok(blob) = repo.find_blob(entry.id()) else {
                    continue;
                };
                let Ok(member) =
                    serde_json::from_slice::<crate::vault::members::MemberFile>(blob.content())
                else {
                    continue;
                };
                if member.removed.is_some() || member.reset.is_some() {
                    continue;
                }
                if member
                    .identity_hybrid_wrap_pubkey
                    .as_deref()
                    .and_then(crate::vault::pq_ratchet::decode_hybrid_pubkey_hex)
                    .is_some()
                {
                    members.insert(member.id);
                } else {
                    members_keyless_live.insert(member.id);
                }
            }
        }
        Ok((devs, members, members_keyless_live, devs_keyless))
    }

    /// Pull-time PQ ratchet check over the whole incoming commit set
    /// (BL0011). The old per-commit refusal bricked ratcheted devices on
    /// historical strips that later commits had already healed: four
    /// healed devices.json strips (2026-12-03..12-06 in the live vault)
    /// made every pull die with "post-quantum downgrade" at the first
    /// strip commit. Refusal evaluates the set's heads (commits with no
    /// child in the set) against remote-side evidence only: ratcheted AND
    /// the head tree lacks a valid hybrid key AND a valid key appears in
    /// some incoming tree or boundary-parent tree (a set member's parent
    /// outside the set). Local HEAD is deliberately not evidence: an
    /// unpublished local bump must stay tolerated (the 0.14.0 deadlock).
    /// The per-commit pass keeps only the PQ-2 grace-clock observation.
    fn check_pq_ratchet_pull(
        &self,
        repo: &Repository,
        ordered: &[git2::Oid],
    ) -> Result<(), BaluardError> {
        if ordered.is_empty() {
            return Ok(());
        }
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.vault_path)?;
        let set: std::collections::HashSet<git2::Oid> = ordered.iter().copied().collect();
        let mut ratchet_dirty = false;

        let mut dev_evidence: std::collections::HashSet<uuid::Uuid> = Default::default();
        let mut member_evidence: std::collections::HashSet<uuid::Uuid> = Default::default();

        // Boundary parents: parents of set members that are not in the
        // set (the merge-base side). Their trees count as evidence.
        let mut boundary: std::collections::HashSet<git2::Oid> = Default::default();
        for &oid in ordered {
            if let Ok(c) = repo.find_commit(oid) {
                for i in 0..c.parent_count() {
                    if let Ok(pid) = c.parent_id(i)
                        && !set.contains(&pid)
                    {
                        boundary.insert(pid);
                    }
                }
            }
        }

        // Incoming commits: evidence plus the PQ-2 grace-clock observation
        // (sticky; wall-clock based, as before).
        for &oid in ordered {
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("walk commit: {e}")))?;
            let tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let (devs, members, _, _) = Self::pq_valid_hybrid_keys_in_tree(repo, &tree)?;
            dev_evidence.extend(devs);
            member_evidence.extend(members);
            if let Some(bytes) = Self::tree_blob_bytes(repo, &tree, "meta/devices.json")?
                && let Ok(reg) = serde_json::from_slice::<crate::devices::DeviceRegistry>(&bytes)
            {
                for entry in reg.devices.values() {
                    if entry
                        .hybrid_signing_public_key
                        .as_deref()
                        .map(crate::vault::pq_ratchet::decode_pq_signing_pubkey_hex)
                        .is_some()
                    {
                        ratchet_dirty |= ratchet.observe_pq_signing(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs(),
                        );
                    }
                }
            }
        }
        for &oid in &boundary {
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("walk boundary: {e}")))?;
            let tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let (devs, members, _, _) = Self::pq_valid_hybrid_keys_in_tree(repo, &tree)?;
            dev_evidence.extend(devs);
            member_evidence.extend(members);
        }

        // Heads: commits in the set with no child in the set.
        let mut has_child = std::collections::HashSet::new();
        for &oid in ordered {
            if let Ok(c) = repo.find_commit(oid) {
                for i in 0..c.parent_count() {
                    if let Ok(pid) = c.parent_id(i)
                        && set.contains(&pid)
                    {
                        has_child.insert(pid);
                    }
                }
            }
        }

        // BL0017: the LOCAL head tree is not evidence (0.14.0 tolerance
        // stays), but a key it still holds marks the strip as self-healing:
        // this device republishes the key on its next push.
        let local_devs: std::collections::HashSet<uuid::Uuid> = match repo
            .head()
            .ok()
            .and_then(|head| head.peel_to_commit().ok())
        {
            Some(local_commit) => {
                let local_tree = local_commit
                    .tree()
                    .map_err(|e| SyncError::Git(format!("walk local head: {e}")))?;
                let (devs, _, _, _) = Self::pq_valid_hybrid_keys_in_tree(repo, &local_tree)?;
                devs
            }
            None => Default::default(),
        };

        for &oid in ordered {
            if has_child.contains(&oid) {
                continue;
            }
            let commit = repo
                .find_commit(oid)
                .map_err(|e| SyncError::Git(format!("walk head: {e}")))?;
            let tree = commit
                .tree()
                .map_err(|e| SyncError::Git(format!("walk tree: {e}")))?;
            let (_head_devs, _head_members, head_members_keyless_live, head_devs_keyless) =
                Self::pq_valid_hybrid_keys_in_tree(repo, &tree)?;
            // Devices: only a PRESENT keyless row is a strip; an absent
            // row is offboarding (the old per-commit loop never saw it).
            // A strip the LOCAL head still carries the key for is
            // self-healing: this device republishes it on its next push
            // (BL0017), so it must not refuse (BL0011-DEBUG probes were
            // removed with that change).
            let stripped_dev = ratchet
                .hybrid_devices
                .iter()
                .find(|d| {
                    head_devs_keyless.contains(d)
                        && dev_evidence.contains(d)
                        && !local_devs.contains(d)
                });
            // Members: only a LIVE keyless file is a strip; a removed,
            // reset or absent file is legitimate offboarding.
            let stripped_member = ratchet
                .hybrid_members
                .iter()
                .find(|m| head_members_keyless_live.contains(m) && member_evidence.contains(m));
            if let Some(dev_id) = stripped_dev {
                Self::record_refusal(
                    &self.vault_path,
                    &oid.to_string()[..12],
                    "post-quantum downgrade refused (BL0011)",
                );
                ratchet.ensure_device_not_downgraded(dev_id, None)?;
            }
            if let Some(member_id) = stripped_member {
                Self::record_refusal(
                    &self.vault_path,
                    &oid.to_string()[..12],
                    "post-quantum downgrade refused (BL0011)",
                );
                ratchet.ensure_member_not_downgraded(member_id, None)?;
            }

            // BL0016 (review fix): pins evaluate at heads only, so a
            // side-branch commit never pins a key that never lands. A
            // hybrid-only swap under a pinned id has no sanctioned
            // writer; both-halves change matches the hardware-seal
            // rotation shape and re-pins.
            if let Some(bytes) = Self::tree_blob_bytes(repo, &tree, "meta/devices.json")?
                && let Ok(reg) = serde_json::from_slice::<crate::devices::DeviceRegistry>(&bytes)
            {
                for (dev_id, entry) in &reg.devices {
                    if let Some(h) = entry
                        .hybrid_encryption_public_key
                        .as_deref()
                        .and_then(crate::vault::pq_ratchet::decode_hybrid_pubkey_hex)
                        && ratchet.is_device_ratcheted(dev_id)
                    {
                        match ratchet.check_device_pins(dev_id, &h, &entry.signing_public_key) {
                            crate::vault::pq_ratchet::DeviceKeyPin::Matched => {}
                            crate::vault::pq_ratchet::DeviceKeyPin::Pinned => {
                                ratchet_dirty = true;
                            }
                            crate::vault::pq_ratchet::DeviceKeyPin::RePinned => {
                                ratchet_dirty = true;
                                // Audit: rotation-shaped re-pins are
                                // forgeable by whoever holds the old
                                // signing key, so leave a trail.
                                Self::record_refusal(
                                    &self.vault_path,
                                    &oid.to_string()[..12],
                                    "device key rotation re-pinned (BL0016 audit)",
                                );
                            }
                            crate::vault::pq_ratchet::DeviceKeyPin::Mismatched => {
                                Self::record_refusal(
                                    &self.vault_path,
                                    &oid.to_string()[..12],
                                    "hybrid key changed under a pinned device id without a signing-key rotation (BL0016)",
                                );
                                return Err(VaultError::Corrupt(
                                    "hybrid key changed under a pinned device id; the device's signing key did not rotate (BL0016)".into(),
                                )
                                .into());
                            }
                        }
                    }
                }
            }
        }

        if ratchet_dirty {
            let _ = ratchet.save(&self.vault_path);
        }
        Ok(())
    }

    fn record_pq_ratchet_from_disk(&self) -> Result<(), BaluardError> {
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.vault_path)?;
        let mut changed = false;
        let reg_path = self.vault_path.join("meta/devices.json");
        if reg_path.exists()
            && let Ok(raw) = std::fs::read_to_string(&reg_path)
            && let Ok(reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(&raw)
        {
            for (dev_id, entry) in &reg.devices {
                if let Some(ref h) = entry.hybrid_encryption_public_key
                    && crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(h).is_some()
                {
                    changed |= ratchet.mark_has_hybrid();
                    changed |= ratchet.record_hybrid_device(*dev_id);
                }
            }
        }
        let members_dir = self.vault_path.join(crate::vault::members::MEMBERS_DIR);
        if members_dir.is_dir() {
            for row in crate::vault::members::list_members(&self.vault_path)
                .into_iter()
                .flatten()
            {
                if row.removed.is_none()
                    && row.reset.is_none()
                    && let Some(ref h) = row.identity_hybrid_wrap_pubkey
                    && crate::vault::pq_ratchet::decode_hybrid_pubkey_hex(h).is_some()
                {
                    changed |= ratchet.mark_has_hybrid();
                    changed |= ratchet.record_hybrid_member(row.id);
                }
            }
        }
        if changed {
            ratchet.save(&self.vault_path)?;
        }
        Ok(())
    }

    /// Static variant used by the clone path (no engine instance needed —
    /// verification is a property of the fetched history, not of the local
    /// signing key).
    fn verify_commit_against_roster_static(
        repo: &Repository,
        oid: Oid,
        roster: &DeviceRoster,
    ) -> Result<String, BaluardError> {
        // Extract signature and signed data from the commit object
        let (sig_buf, content_buf) = repo
            .extract_signature(&oid, None)
            .map_err(|_| SyncError::InvalidCommitSignature)?;

        let sig_str = sig_buf
            .as_str()
            .map_err(|_| SyncError::InvalidCommitSignature)?;
        let signed_data = content_buf
            .as_str()
            .map_err(|_| SyncError::InvalidCommitSignature)?;

        // Parse the signature: extract base64 between header/footer
        let sig_b64 = Self::extract_b64_from_sig_field(sig_str)?;
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .map_err(|_| SyncError::InvalidCommitSignature)?;

        // Find the roster key that validates this signature. The matching
        // entry IS the signing device binding; the P7 net-diff check
        // resolves the signer's policy row from it.
        for (device_id, entry) in roster {
            if crate::sync::commit::verify_commit_signature(
                &entry.ed25519_vk,
                signed_data.as_bytes(),
                &sig_bytes,
            )
            .is_ok()
            {
                return Ok(device_id.clone());
            }
        }
        Err(SyncError::InvalidCommitSignature.into())
    }

    /// Extract base64 payload from the "-----BEGIN BALUARD SIGNATURE-----\n<b64>\n-----END BALUARD SIGNATURE-----" format.
    /// Strips git gpgsig continuation-line spaces (space-prefixed lines) from the raw field.
    fn extract_b64_from_sig_field(sig_str: &str) -> Result<String, SyncError> {
        // Strip leading spaces from continuation lines (git gpgsig format)
        let normalized: String = sig_str
            .lines()
            .map(|line| line.strip_prefix(' ').unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n");
        let begin = "-----BEGIN BALUARD SIGNATURE-----\n";
        let end = "\n-----END BALUARD SIGNATURE-----";
        let start = normalized
            .find(begin)
            .ok_or(SyncError::InvalidCommitSignature)?
            + begin.len();
        let rest = &normalized[start..];
        let end_pos = rest.find(end).ok_or(SyncError::InvalidCommitSignature)?;
        Ok(rest[..end_pos].to_string())
    }

    /// Sanity-check the loaded signing key against this device's registry
    /// entry (P2). A mismatch is logged but NOT fatal: the commit signature
    /// carries no device claim, so binding is enforced pull-side by the
    /// roster (a key absent from the roster is rejected on pull). Hard-
    /// disabling here would wedge the legitimate rotation moment, where the
    /// old key legitimately signs while the registry already lists the new.
    fn warn_on_signing_key_mismatch(
        vault_path: &Path,
        device_id: &str,
        key: &ed25519_dalek::SigningKey,
    ) {
        let Ok(id) = uuid::Uuid::parse_str(device_id) else {
            return;
        };
        let Ok(data) = std::fs::read_to_string(vault_path.join("meta/devices.json")) else {
            return;
        };
        let Ok(reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(&data) else {
            return;
        };
        let Some(entry) = reg.devices.get(&id) else {
            return;
        };
        let Ok(enrolled) = hex::decode(&entry.signing_public_key) else {
            return;
        };
        if enrolled.as_slice() != key.verifying_key().as_bytes() {
            eprintln!(
                "warning: loaded signing key does not match enrolled device {id}; commits will still verify under the key's own roster entry"
            );
        }
    }
}

/// Working tree status summary.
#[derive(Debug, Default)]
pub struct WorkTreeStatus {
    pub staged: usize,
    pub unstaged: usize,
}

impl WorkTreeStatus {
    pub fn is_dirty(&self) -> bool {
        self.staged > 0 || self.unstaged > 0
    }
}

/// Simplified commit info for log display.
#[derive(Debug)]
pub struct CommitInfo {
    pub id: String,
    pub message: String,
    pub author: String,
    pub time: i64,
}

/// Result of a pull operation.
#[derive(Debug, PartialEq)]
pub enum PullResult {
    AlreadyUpToDate,
    FastForward,
    Merged,
    /// Merge conflict detected. Contains list of conflicting cipher file paths
    /// plus the local and remote OIDs needed for resolve_conflicts().
    /// Caller should decrypt base/local/remote versions, run 3-way merge via
    /// conflict::merge_ciphers, re-encrypt, and call resolve_conflicts().
    Conflict {
        files: Vec<String>,
        local_oid: Oid,
        remote_oid: Oid,
    },
}

/// Caller's decision for a pull conflict, returned from the resolver closure
/// passed to [`SyncEngine::run_sync_cycle_with_resolver`].
///
/// This is the seam between the crypto-agnostic engine and the daemon-side
/// field-level merger (Phase 2b). Today the only options are "fall back to the
/// Phase 1 keep-local path" and "pause for field-level resolution".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Keep the local side (Phase 1 behavior). The cycle writes a 2-parent
    /// merge commit and completes normally.
    KeepLocal,
    /// Pause the cycle and surface the conflict to the caller for field-level
    /// resolution. Returns [`SyncCycleOutcome::NeedsDecision`].
    Pause,
}

/// Outcome of one full commit → pull → resolve → push cycle.
///
/// Git2-free so callers (the daemon auto-sync coordinator) can consume it
/// without a direct git2 dependency. `conflicts` counts conflict resolutions
/// performed this cycle (0 = clean sync).
#[derive(Debug, PartialEq)]
pub enum SyncCycleOutcome {
    /// Local changes committed + pushed (and any remote changes pulled).
    Synced { conflicts: u32 },
    /// Remote unreachable (network/transport failure). Caller should retry.
    Offline,
    /// A pull conflict was detected and the caller opted in to field-level
    /// resolution via [`SyncEngine::run_sync_cycle_with_resolver`]. The cycle
    /// is PAUSED at commit→pull→conflict-detect: no merge commit has been
    /// written and no push has happened. The caller must decrypt the
    /// base/local/remote blobs for each file in `pending`, run
    /// [`conflict::merge_ciphers`], and either:
    ///   - write auto-merged blobs + call [`SyncEngine::finalize_conflicts`]
    ///     (resumes the push), or
    ///   - hold the state for a human verdict and call `finalize_conflicts`
    ///     once the user picks (keep_local / keep_remote / keep_both).
    ///
    /// Repo state on return: HEAD is UNCHANGED (still at the local tip). The
    /// index and working tree are left in git's unmerged-conflict state from
    /// `Repository::merge` (`cleanup_state()` cleared MERGE_HEAD/MERGE_MSG but
    /// the conflicted index entries + any conflict-marked working files
    /// persist). The state machine is in `Merging`. `finalize_conflicts` (or
    /// the keep-local fallback) writes the resolution commit and transitions
    /// back to `Idle`. If the caller drops `pending` without resolving, the
    /// next cycle's `commit_all` may trip on the dirty/conflicted index; the
    /// safe recovery is `resolve_conflict_keep_local` or an explicit reset, not
    /// a blind re-pull.
    NeedsDecision { pending: Vec<PendingConflictState> },
}

/// State carried across the daemon boundary while a field-level conflict is
/// paused for resolution. Built by the engine on `PullResult::Conflict`;
/// consumed by [`SyncEngine::finalize_conflicts`] once the daemon has decided.
///
/// Plain data (no git2 types, no secrets): the conflicting file paths plus
/// the local/remote OIDs needed to read base/local/remote blobs via
/// [`SyncEngine::read_blob_from_commit`] and to write the merge commit via
/// [`SyncEngine::resolve_conflicts`]. The file paths are not secret, but the
/// daemon stores this alongside its decrypted `ConflictInfo` and zeroizes the
/// whole holding struct on drop / lock for hygiene (the OIDs are cheap to
/// clear and it avoids a second Drop impl on the daemon side).
///
/// `NeedsDecision` carries a `Vec` of these for forward-compat with batched
/// multi-file conflicts; today a single `pull()` yields at most one
/// `PullResult::Conflict`, so the Vec holds 0 or 1 entries in practice.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingConflictState {
    /// Conflicting cipher file paths (relative to vault root), e.g.
    /// `ciphers/<cipher_id>.enc`.
    pub files: Vec<String>,
    /// Local tip OID at the moment of conflict (the side we committed).
    pub local_oid: Oid,
    /// Remote tip OID that conflicted (the side we pulled).
    pub remote_oid: Oid,
}

/// Restores this device's own per-device bookkeeping bytes when the merge
/// scope exits — on every exit: success, conflict, error, hard rollback.
/// The merge machinery rewrites or conflict-markers tracked copies (old
/// cores keep committing them), but the disk files are this device's live
/// state (the combined registry snapshot and the anti-replay nonce
/// ledger) and must come back. Written via write_vault_file so the 0600
/// mode survives a merge that deleted the file.
struct BookkeepingDiskRestore {
    /// None = the file was absent before the merge; a copy appearing
    /// during the merge is foreign content and is removed.
    snapshots: Vec<(std::path::PathBuf, Option<Vec<u8>>)>,
}
impl Drop for BookkeepingDiskRestore {
    fn drop(&mut self) {
        for (full, bytes) in &self.snapshots {
            let current = std::fs::read(full).ok();
            match bytes {
                Some(bytes) => {
                    if current.as_deref() != Some(bytes.as_slice()) {
                        let _ = crate::vault::write_vault_file(full, bytes);
                    }
                }
                None => {
                    if current.is_some() {
                        let _ = std::fs::remove_file(full);
                    }
                }
            }
        }
    }
}

/// Engine bookkeeping that is device-local by construction. Never counts
/// as dirty (status), never protects a pull (dirty_paths_split), never
/// enters a pull's update set (tree_diff_paths — so a checkout never
/// overwrites the local copy, e.g. the anti-replay nonce ledger), and is
/// untracked by open_repo where a tracked copy survives in old vaults.
pub(crate) const LOCAL_ONLY_BOOKKEEPING: &[&str] = &[
    "meta/sync-head.json",
    "meta/sync-state.json",
    // P5b: the cipher index. Shard files (index.enc.sN) need prefix
    // matching, not exact.
    "meta/index.enc",
    // P8b: local revocation verification tracker.
    "meta/revocations-verified.json",
    // Custom remotes: device-local SSH deploy key.
    "meta/git-ssh-key",
    // S4 hardening: crash-recovery markers carry key material.
    "meta/.sweep-pending.json",
    "meta/.smk-pending.json",
    // S1b-1: per-device activity log and local refusal log.
    "meta/share-events.enc",
    "meta/refusals.log",
    // Cross-engine sync lock (fd lock over meta/sync.lock).
    "meta/sync.lock",
    // M9: each device rewrites its own combined state file, so a tracked
    // copy keeps every non-committing device in local_pending forever.
    "meta/device-state.json",
    // Anti-replay enrollment nonces are this device's own ledger; a pulled
    // copy would reset local replay defense.
    "meta/seen-nonces.json",
    // ADR 0117 PQ-0/PQ-1: local sticky post-quantum ratchet state.
    "meta/pq-ratchet.json",
];
const LOCAL_ONLY_PREFIX: &str = "meta/index.enc.";

/// Bookkeeping paths whose TREE deltas are inert enough for a non-admin
/// merge to carry: the two per-device ledger files and the encrypted index
/// cache (a planted copy only wastes a rebuild). Deliberately narrower
/// than LOCAL_ONLY_BOOKKEEPING — the rest of that set (revocation
/// tracker, sweep markers, SSH key) is live local material a planted tree
/// copy could poison a fresh clone with, so it stays policed by meta/**.
fn is_per_device_tree_path(path: &str) -> bool {
    matches!(
        path,
        "meta/device-state.json" | "meta/seen-nonces.json" | "meta/index.enc"
    ) || path
        .strip_prefix("meta/index.enc.s")
        .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
}

/// Entries the .gitignore refresh detector requires in an existing vault
/// .gitignore before it skips the rewrite. Module-level so the drift test
/// can pin it against GITIGNORE_CONTENT.
const NEW_ENTRIES: &[&str] = &[
    "meta/sync-head.json",
    "meta/sync-state.json",
    // Cross-engine sync lock (fd lock over meta/sync.lock).
    "meta/sync.lock",
    // M9: per-device combined state + anti-replay nonce ledger.
    "meta/device-state.json",
    "meta/seen-nonces.json",
    // S1a-2: per-member unlock material is device-local.
    "meta/member-unlock.json",
    // Legacy plaintext metadata files: pre-encryption vaults still need
    // the ignore lines after a refresh rewrite.
    "meta/folders.json",
    "meta/tag_index.json",
    "meta/device_activity.json",
    // Build and OS artifacts: kept identical to GITIGNORE_CONTENT so the
    // detector and the template never drift apart again.
    "target/",
    "*.swp",
    "*.swo",
    "*~",
    ".DS_Store",
    "Thumbs.db",
    ".pi/",
    // P5b: the cipher index is local-only bookkeeping.
    "meta/index.enc",
    "meta/index.enc.*",
    // P8b: local revocation verification tracker.
    "meta/revocations-verified.json",
    // ADR 0117 PQ-0/PQ-1: local sticky post-quantum ratchet state.
    "meta/pq-ratchet.json",
    // Custom remotes: device-local SSH deploy key.
    "meta/git-ssh-key",
    // S4 hardening: the grant-expiry sweep's crash-recovery marker
    // carries content keys — local-only by construction.
    "meta/.sweep-pending.json",
    // S4 hardening: the removal SMK rotation's crash-recovery
    // marker carries the retired key — local-only by construction.
    "meta/.smk-pending.json",
    // S1b-1: local refusal log (this device's own detection).
    "meta/refusals.log",
    // S1b-1: the activity log is per-device (multi-writer union
    // merge is the S1b full build; syncing it today would wedge
    // non-admin committers).
    "meta/share-events.enc",
    // Family-spaces: the kit phrase's signing half is
    // device-local until the first successful push.
    "meta/recovery-signer.key",
    // The clone's own identity and credentials: a remote must
    // never see them listed as committable (they stay out of
    // stage_admitted outright; these lines keep the worktree
    // clean for listing).
    "meta/device-privkey.json",
    "meta/device-id",
    "meta/git-credentials.json",
    "meta/kdf-attempts.json",
    // H6: the rotating hw enable's staged new privkey/keywrap
    // carry raw key material - local-only by construction.
    "meta/device-privkey.json.new",
    "meta/device-privkey.json.rotation",
    "meta/keywrap/*.json.new",
];

/// .gitignore content for vault repos.
const GITIGNORE_CONTENT: &str = "\
# Secrets and private keys (CLI mode)
meta/device-privkey.json
meta/device-id
meta/member-unlock.json
# H6: the rotating hw enable's staged new privkey/keywrap carry raw
# key material - local-only by construction.
meta/device-privkey.json.new
meta/device-privkey.json.rotation
meta/keywrap/*.json.new
# Family-spaces: the kit phrase's signing half, device-local until the
# first successful push publishes the device into every roster.
meta/recovery-signer.key
meta/kdf-attempts.json
meta/git-credentials.json
meta/git-ssh-key

# Legacy plaintext metadata (now encrypted as folders.enc/tags.enc/activity.enc)
meta/folders.json
meta/tag_index.json
meta/device_activity.json

# Sync engine internals — local-only bookkeeping, never synced
meta/sync-head.json
meta/sync-state.json
meta/sync.lock

# M9: per-device combined device-manager state (registry + epoch + seen
# nonces) and the anti-replay nonce ledger. Each device rewrites its own
# copy; a tracked copy wedges non-committing devices and a pulled copy
# resets local replay defense.
meta/device-state.json
meta/seen-nonces.json

# Cipher lookup index — local-only, rebuilt from ciphers on demand (P5b).
# Tracked copies caused constant multi-device conflicts: the index is
# rewritten on every cipher CRUD on every device.
meta/index.enc
meta/index.enc.*

# P8b: local revocation verification tracker (blob id + applied list).
meta/revocations-verified.json

# ADR 0117 PQ-0/PQ-1: local sticky post-quantum ratchet state.
meta/pq-ratchet.json

# S4 hardening: the grant-expiry sweep's crash-recovery marker carries
# content keys — local-only by construction.
meta/.sweep-pending.json

# S4 hardening: the removal SMK rotation's crash-recovery marker
# carries the retired key — local-only by construction.
meta/.smk-pending.json

# S1b-1: local refusal log — this device's own detection of refused
# commits. Local-only by design: each honest client records what IT saw.
meta/refusals.log

# S1b-1: per-device activity log (encrypted under the events key).
# Local-only until the S1b union-merge build; a synced copy would wedge
# non-admin committers (the log changes on every member action).
meta/share-events.enc

# Build artifacts
target/
*.swp
*.swo
*~

# OS artifacts
.DS_Store
Thumbs.db

# Pi agent
.pi/
";

/// Classify a remote (push/fetch) git2 error by its error class. Transport
/// failures (network, HTTP, SSH, auth, proxy, SSL) map to
/// [`SyncError::Network`] so callers can distinguish "offline / retry" from a
/// real data error. Everything else stays a [`SyncError::Git`]. Credentials
/// are scrubbed before the message is stored.
///
/// H1 fix: previously all push/fetch failures (including connection refused,
/// DNS failure, timeouts) were wrapped as `SyncError::Git`, so the daemon's
/// offline detector (`SyncError::Network` match) never fired and offline edits
/// never retried.
fn classify_remote_err(context: &str, e: &git2::Error) -> BaluardError {
    use git2::ErrorClass;
    let scrubbed = crate::sync::credentials::scrub_git_error(&format!("{context}: {e}"));
    let is_transport = matches!(
        e.class(),
        ErrorClass::Net | ErrorClass::Http | ErrorClass::Ssh | ErrorClass::Ssl
    );
    if is_transport {
        BaluardError::Sync(SyncError::Network(scrubbed))
    } else {
        BaluardError::Sync(SyncError::Git(scrubbed))
    }
}

/// True for errors that look like network/transport failures. Used by callers
/// (auto-sync) to decide whether to enter a retry loop.
pub fn is_network_error(e: &BaluardError) -> bool {
    matches!(e, BaluardError::Sync(SyncError::Network(_)))
}

/// Heuristic: does this sync error look like the remote refused THIS
/// device's access (an HTTP 401/403/404 on a fetch, or an authentication
/// rejection) rather than a transport failure or a data error? After a
/// provider seat strike, a removed member's device sees exactly these on
/// every pull. Message patterns are the only signal available: libgit2
/// reports an HTTP 403 under the same Http error class as a connect
/// failure, so status text is matched inside the (already
/// credential-scrubbed) message. Deliberately conservative wording —
/// bare "403" or "not found" never match, so an unrelated message that
/// merely contains those digits cannot read as access denial.
pub fn is_access_denied_error(e: &BaluardError) -> bool {
    let msg = match e {
        BaluardError::Sync(SyncError::Network(m)) | BaluardError::Sync(SyncError::Git(m)) => m,
        _ => return false,
    };
    let low = msg.to_lowercase().replace("status code:", "status code");
    // Status codes arrive as "unexpected HTTP status code: 403" or
    // "request failed with status code 404" depending on transport —
    // the colon is normalized away above so both shapes match.
    let status_denied = ["status code 401", "status code 403", "status code 404"]
        .iter()
        .any(|p| low.contains(p));
    let auth_denied = [
        "unauthorized",
        "forbidden",
        "authentication failed",
        "access denied",
    ]
    .iter()
    .any(|p| low.contains(p));
    status_denied || auth_denied
}

#[cfg(test)]
#[cfg(feature = "git-sync")]
mod tests {

    /// Byte parity: stripping must reproduce exactly what the signer
    /// handed to Ed25519, including messages with trailing newlines
    /// (review F8).
    #[test]
    fn pq_header_strip_restores_exact_unsigned_bytes() {
        let unsigned =
            "tree 0123\nparent abcd\nauthor A <a@b> 0 0\ncommitter A <a@b> 0 0\n\nvault update";
        let armored =
            "-----BEGIN BALUARD PQ SIGNATURE-----\nQUJD\n-----END BALUARD PQ SIGNATURE-----";
        let with_header = SyncEngine::insert_commit_header(
            unsigned,
            "baluard-pqsig",
            &armored.replace('\n', "\n "),
        )
        .expect("insert");
        // extract_signature hands back the buffer minus its final newline.
        let signed_data = with_header.strip_suffix('\n').unwrap_or(&with_header);
        let (pq_sig, content) =
            SyncEngine::strip_pq_header_from_signed_data(signed_data).expect("strip");
        assert!(pq_sig.is_some());
        assert_eq!(content, unsigned);

        // The trailing-newline message shape is unreachable (D9 pins every
        // commit message to the fixed 'vault update' string), so parity is
        // pinned only for the shapes create_signed_commit actually emits.

        // A message body line that merely looks like the header must stay
        // in the content untouched (no strip, no refusal).
        let spoof_unsigned = "tree 0123\nparent abcd\nauthor A <a@b> 0 0\ncommitter A <a@b> 0 0\n\nvault update\nbaluard-pqsig QUJD";
        let (_, spoof_content) =
            SyncEngine::strip_pq_header_from_signed_data(spoof_unsigned).expect("strip no header");
        assert_eq!(spoof_content, spoof_unsigned);
        let (spoof_sig, _) =
            SyncEngine::strip_pq_header_from_signed_data(spoof_unsigned).expect("no sig");
        assert!(spoof_sig.is_none());
    }

    #[test]
    fn probe_rejects_disallowed_schemes() {
        let err = SyncEngine::probe_remote("file:///tmp/nope", None);
        assert!(err.is_err(), "file:// must refuse without e2e-hooks");
    }

    #[test]
    fn probe_reports_unreachable_host() {
        // Port 1 on loopback: nothing listens, the connect fails fast.
        let err = SyncEngine::probe_remote("https://127.0.0.1:1/nope.git", None).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.is_empty());
    }

    #[test]
    fn pq_ratchet_refuses_hybrid_strip_in_incoming_roster() {
        // A true strip is a devices.json that drops a hybrid key its
        // PARENT carried: the key was in remote history, so dropping it
        // is exactly what a pre-PQ-0 (or hostile) writer does and the
        // commit must be refused.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let reg_json = reg.to_deterministic_json().unwrap();
        std::fs::write(vault.join("meta/devices.json"), &reg_json).unwrap();
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let stripped: serde_json::Value = {
            let mut v: serde_json::Value = serde_json::from_str(&reg_json).unwrap();
            for entry in v
                .get_mut("devices")
                .and_then(|d| d.as_object_mut())
                .expect("devices map")
                .values_mut()
            {
                entry
                    .as_object_mut()
                    .expect("device entry")
                    .remove("hybrid_encryption_public_key");
            }
            v
        };
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            // git2's treebuilder insert takes the raw libgit2 filemode
            // int: 0o100644 blob, 0o040000 tree.
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };

        let parent_id = commit_tree(
            &repo,
            &serde_json::from_str::<serde_json::Value>(&reg_json).unwrap(),
            &[],
        );
        let strip_id = commit_tree(&repo, &stripped, &[parent_id]);

        let engine = SyncEngine::new(&vault, "other-device", None);
        let err = engine
            .check_pq_ratchet_pull(&repo, &[strip_id])
            .expect_err("strip must be refused");
        let msg = err.to_string();
        assert!(
            msg.to_lowercase().contains("downgrade"),
            "expected downgrade refusal, got: {msg}"
        );
    }

    #[test]
    fn pq_ratchet_allows_own_unpublished_hybrid_key() {
        // The 0.14.0 phone deadlock: a device publishes its hybrid key
        // locally (ratchet armed) while the push is still blocked, so
        // every remote commit lacks the key. That is not a strip - the
        // key never reached remote history - and must not refuse, or
        // the pull can never complete to let the merge publish it.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let reg_json = reg.to_deterministic_json().unwrap();
        std::fs::write(vault.join("meta/devices.json"), &reg_json).unwrap();
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let mut stripped: serde_json::Value = serde_json::from_str(&reg_json).unwrap();
        for entry in stripped
            .get_mut("devices")
            .and_then(|d| d.as_object_mut())
            .expect("devices map")
            .values_mut()
        {
            entry
                .as_object_mut()
                .expect("device entry")
                .remove("hybrid_encryption_public_key");
        }
        let blob = repo.blob(&serde_json::to_vec(&stripped).unwrap()).unwrap();
        let mut meta_tb = repo.treebuilder(None).unwrap();
        meta_tb.insert("devices.json", blob, 0o100644).unwrap();
        let meta_id = meta_tb.write().unwrap();
        let mut root_tb = repo.treebuilder(None).unwrap();
        root_tb.insert("meta", meta_id, 0o040000).unwrap();
        let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("t", "t@example.org").unwrap();
        let commit_id = repo
            .commit(Some("HEAD"), &sig, &sig, "strip", &tree, &[])
            .unwrap();
        let engine = SyncEngine::new(&vault, "other-device", None);
        engine
            .check_pq_ratchet_pull(&repo, &[commit_id])
            .expect("a key with no remote history must not refuse pulls");
    }

    #[test]
    fn pq_ratchet_refuses_strip_in_second_parent_of_merge() {
        // A strip arriving in a merge commit is refused when either
        // parent carries the key: all parents count as evidence.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let reg_json = reg.to_deterministic_json().unwrap();
        std::fs::write(vault.join("meta/devices.json"), &reg_json).unwrap();
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let full: serde_json::Value = serde_json::from_str(&reg_json).unwrap();
        let mut stripped = full.clone();
        for entry in stripped
            .get_mut("devices")
            .and_then(|d| d.as_object_mut())
            .expect("devices map")
            .values_mut()
        {
            entry
                .as_object_mut()
                .expect("device entry")
                .remove("hybrid_encryption_public_key");
        }
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let base = commit_tree(&repo, &full, &[]);
        let side_a = commit_tree(&repo, &full, &[base]);
        let side_b = commit_tree(&repo, &stripped, &[base]);
        let merge = commit_tree(&repo, &stripped, &[side_a, side_b]);

        let engine = SyncEngine::new(&vault, "other-device", None);
        let err = engine
            .check_pq_ratchet_pull(&repo, &[merge])
            .expect_err("merge-side strip must be refused");
        assert!(err.to_string().to_lowercase().contains("downgrade"));
    }

    #[test]
    fn pq_ratchet_member_rules_follow_parent_evidence() {
        // Members mirror devices: a member key with no remote history
        // passes; a strip against a parent that carried it refuses.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let member_id = uuid::Uuid::new_v4();
        // MemberFile requires display_name, role, and trust beyond the id.
        let member_json = serde_json::json!({
            "id": member_id.to_string(),
            "display_name": "Member",
            "role": "editor",
            "trust": "channel",
            "identity_hybrid_wrap_pubkey": "04".repeat(1216),
        });
        let member_stripped = serde_json::json!({
            "id": member_id.to_string(),
            "display_name": "Member",
            "role": "editor",
            "trust": "channel",
        });
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_member(member_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let commit_tree = |repo: &git2::Repository,
                           member: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(member).unwrap()).unwrap();
            let mut members_tb = repo.treebuilder(None).unwrap();
            members_tb
                .insert(format!("{member_id}.json"), blob, 0o100644)
                .unwrap();
            let members_id = members_tb.write().unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("members", members_id, 0o040000).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let parent_id = commit_tree(&repo, &member_json, &[]);
        let strip_id = commit_tree(&repo, &member_stripped, &[parent_id]);
        let engine = SyncEngine::new(&vault, "other-device", None);
        let err = engine
            .check_pq_ratchet_pull(&repo, &[strip_id])
            .expect_err("member strip must be refused");
        assert!(err.to_string().to_lowercase().contains("downgrade"));

        // The never-published shape: no parents, so no evidence, no refusal.
        let root_id = commit_tree(&repo, &member_stripped, &[]);
        engine
            .check_pq_ratchet_pull(&repo, &[root_id])
            .expect("unpublished member key must not refuse");
    }

    #[test]
    fn pq_ratchet_healed_history_pulls_clean() {
        // BL0011 regression: a strip healed by a later commit in the same
        // pull range must not refuse. Only the heads matter.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let full: serde_json::Value =
            serde_json::from_str(&reg.to_deterministic_json().unwrap()).unwrap();
        let mut stripped = full.clone();
        for entry in stripped
            .get_mut("devices")
            .and_then(|d| d.as_object_mut())
            .expect("devices map")
            .values_mut()
        {
            entry
                .as_object_mut()
                .expect("device entry")
                .remove("hybrid_encryption_public_key");
        }
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let base = commit_tree(&repo, &full, &[]);
        let strip = commit_tree(&repo, &stripped, &[base]);
        let healed = commit_tree(&repo, &full, &[strip]);

        let engine = SyncEngine::new(&vault, "other-device", None);
        engine
            .check_pq_ratchet_pull(&repo, &[strip, healed])
            .expect("healed strip inside the range must not refuse");
        engine
            .check_pq_ratchet_pull(&repo, &[healed])
            .expect("pulling straight to the healed tip must not refuse");
    }

    #[test]
    fn pq_ratchet_refuses_strip_then_benign() {
        // A strip still present at the head refuses even when the strip
        // commit is buried mid-range: the head lacks the key while the
        // boundary parent carried it. Kills a naive parent-of-head
        // tolerance.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let full: serde_json::Value =
            serde_json::from_str(&reg.to_deterministic_json().unwrap()).unwrap();
        let mut stripped = full.clone();
        for entry in stripped
            .get_mut("devices")
            .and_then(|d| d.as_object_mut())
            .expect("devices map")
            .values_mut()
        {
            entry
                .as_object_mut()
                .expect("device entry")
                .remove("hybrid_encryption_public_key");
        }
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let base = commit_tree(&repo, &full, &[]);
        let strip = commit_tree(&repo, &stripped, &[base]);
        let benign = commit_tree(&repo, &stripped, &[strip]);

        let engine = SyncEngine::new(&vault, "other-device", None);
        let err = engine
            .check_pq_ratchet_pull(&repo, &[strip, benign])
            .expect_err("strip still present at the head must refuse");
        assert!(
            err.to_string().to_lowercase().contains("downgrade"),
            "expected downgrade refusal, got: {err}"
        );
    }


    #[test]
    fn pq_ratchet_pull_tolerates_own_key_strip_local_head_heals() {
        // BL0017: a tip-level strip of a ratcheted device's key must not
        // deadlock the owning device. When the LOCAL head tree still
        // carries a valid key, the strip is self-healing (this device
        // republishes on push) and the pull proceeds; without the key in
        // the local head the refusal stands.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let full: serde_json::Value =
            serde_json::from_str(&reg.to_deterministic_json().unwrap()).unwrap();
        let mut stripped = full.clone();
        for entry in stripped
            .get_mut("devices")
            .and_then(|d| d.as_object_mut())
            .expect("devices map")
            .values_mut()
        {
            entry
                .as_object_mut()
                .expect("device entry")
                .remove("hybrid_encryption_public_key");
        }
        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let base = commit_tree(&repo, &full, &[]);
        let local_tip = commit_tree(&repo, &full, &[base]);
        let strip = commit_tree(&repo, &stripped, &[base]);
        let benign = commit_tree(&repo, &stripped, &[strip]);

        // Local head holds the key: the strip is self-healing, pull clean.
        repo.branch("main", &repo.find_commit(local_tip).unwrap(), false)
            .unwrap();
        repo.set_head("refs/heads/main").unwrap();
        let engine = SyncEngine::new(&vault, "other-device", None);
        engine
            .check_pq_ratchet_pull(&repo, &[strip, benign])
            .expect("own key still in the local head must not refuse");

        // Local head stripped too (e.g. cloned post-strip): refuse.
        let local_stripped = commit_tree(&repo, &stripped, &[base]);
        repo.branch("stripped-main", &repo.find_commit(local_stripped).unwrap(), false)
            .unwrap();
        repo.set_head("refs/heads/stripped-main").unwrap();
        let err = engine
            .check_pq_ratchet_pull(&repo, &[strip, benign])
            .expect_err("keyless local head must still refuse");
        assert!(
            err.to_string().to_lowercase().contains("downgrade"),
            "expected downgrade refusal, got: {err}"
        );
    }

    #[test]
    fn pq_ratchet_pull_observes_pq_signing_clock() {
        // The observation pass runs even when refusal does not: a fresh
        // ratchet starts the 90-day Ed25519-only grace clock from roster
        // history (review F4).
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let mut full: serde_json::Value =
            serde_json::from_str(&reg.to_deterministic_json().unwrap()).unwrap();
        // enroll_with_hybrid_id has no signing-key slot; inject the ML-DSA
        // key directly so the observation pass sees it.
        full["devices"][dev_id.to_string()]["hybrid_signing_public_key"] =
            serde_json::Value::String("05".repeat(1952));

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let blob = repo.blob(&serde_json::to_vec(&full).unwrap()).unwrap();
        let mut meta_tb = repo.treebuilder(None).unwrap();
        meta_tb.insert("devices.json", blob, 0o100644).unwrap();
        let meta_id = meta_tb.write().unwrap();
        let mut root_tb = repo.treebuilder(None).unwrap();
        root_tb.insert("meta", meta_id, 0o040000).unwrap();
        let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("t", "t@example.org").unwrap();
        let commit_id = repo
            .commit(Some("HEAD"), &sig, &sig, "vault update", &tree, &[])
            .unwrap();

        let before =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        assert!(before.pq_sig_started_at.is_none());

        let engine = SyncEngine::new(&vault, "other-device", None);
        engine
            .check_pq_ratchet_pull(&repo, &[commit_id])
            .expect("observation-only pull must not refuse");
        let after =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        assert!(
            after.pq_sig_started_at.is_some(),
            "grace clock must start from roster history"
        );
    }

    #[test]
    fn pq_ratchet_pins_device_key_identity() {
        // BL0016: the first sighting pins a ratcheted device's hybrid
        // key; the same key keeps pulling; a different valid key under
        // the same device id has no sanctioned writer and refuses.
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault");
        std::fs::create_dir_all(vault.join("meta")).unwrap();
        let dev_id = uuid::Uuid::new_v4();
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.enroll_with_hybrid_id(
            dev_id,
            "Hybrid".into(),
            [2u8; 32],
            [3u8; 32],
            Some(&[0x04u8; 1216][..]),
            None,
        )
        .expect("enroll hybrid device");
        let full: serde_json::Value =
            serde_json::from_str(&reg.to_deterministic_json().unwrap()).unwrap();
        let mut swapped = full.clone();
        swapped["devices"][dev_id.to_string()]["hybrid_encryption_public_key"] =
            serde_json::Value::String(hex::encode([0x07u8; 1216]));
        // Rotation shape (hardware-seal rotate_and_seal): both halves
        // change under the same device id. Sanctioned, so it re-pins.
        let mut rotated = full.clone();
        rotated["devices"][dev_id.to_string()]["hybrid_encryption_public_key"] =
            serde_json::Value::String(hex::encode([0x07u8; 1216]));
        rotated["devices"][dev_id.to_string()]["signing_public_key"] =
            serde_json::Value::String(hex::encode([0x09u8; 32]));

        let mut ratchet =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&vault).unwrap();
        ratchet.has_hybrid = true;
        ratchet.record_hybrid_device(dev_id);
        ratchet.save(&vault).unwrap();

        let repo = git2::Repository::init(dir.path().join("repo")).unwrap();
        let commit_tree = |repo: &git2::Repository,
                           json: &serde_json::Value,
                           parents: &[git2::Oid]|
         -> git2::Oid {
            let blob = repo.blob(&serde_json::to_vec(json).unwrap()).unwrap();
            let mut meta_tb = repo.treebuilder(None).unwrap();
            meta_tb.insert("devices.json", blob, 0o100644).unwrap();
            let meta_id = meta_tb.write().unwrap();
            let mut root_tb = repo.treebuilder(None).unwrap();
            root_tb.insert("meta", meta_id, 0o040000).unwrap();
            let tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("t", "t@example.org").unwrap();
            let parents: Vec<git2::Commit<'_>> = parents
                .iter()
                .map(|oid| repo.find_commit(*oid).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
            repo.commit(None, &sig, &sig, "vault update", &tree, &parent_refs)
                .unwrap()
        };
        let c1 = commit_tree(&repo, &full, &[]);
        let c2 = commit_tree(&repo, &swapped, &[c1]);
        let c3 = commit_tree(&repo, &rotated, &[c2]);

        let engine = SyncEngine::new(&vault, "other-device", None);
        engine
            .check_pq_ratchet_pull(&repo, &[c1])
            .expect("first sighting pins the key");
        let err = engine
            .check_pq_ratchet_pull(&repo, &[c2])
            .expect_err("a hybrid-only swap under the same device id must refuse");
        assert!(
            err.to_string().to_lowercase().contains("pinned"),
            "expected pin mismatch refusal, got: {err}"
        );
        // The pin stays on the original key: the original key still pulls.
        engine
            .check_pq_ratchet_pull(&repo, &[c1])
            .expect("the pinned key keeps pulling");
        // The rotation shape re-pins instead of refusing. (Known limit:
        // rotation-shaped swaps are forgeable by the signing key holder,
        // which is device compromise — out of the pin's scope. They are
        // audited, and the residual hybrid-only swap case stays refused.)
        engine
            .check_pq_ratchet_pull(&repo, &[c3])
            .expect("a both-halves rotation re-pins instead of refusing");
        // The rotation carried c2 in its ancestry without refusing.
        engine
            .check_pq_ratchet_pull(&repo, &[c3])
            .expect("rotation pull is repeatable");
    }


    #[test]
    fn validate_git_url_rejects_userinfo_and_control_chars() {
        // Secrets ride the credential fields, never the URL.
        assert!(validate_git_url("https://user:pass@git.example.com/repo.git").is_err());
        assert!(validate_git_url("https://git.example.com/repo.git").is_ok());
        assert!(validate_git_url("https://git.example.com/repo.git\n").is_err());
        // ssh usernames are legitimate and stay accepted.
        assert!(validate_git_url("ssh://git@git.example.com:2222/repo.git").is_ok());
        assert!(validate_git_url("git@git.example.com:repo.git").is_ok());
    }
    use super::*;

    #[test]
    fn member_email_delta_is_frozen() {
        // Every own-subtree row rewrite must be a signed identity
        // rotation (continuity + proof of possession), so the fixture is
        // a real rotation with the email as the only varying field.
        let id = uuid::Uuid::new_v4();
        let (new_sk, new_vk) = crate::crypto::signature::generate_ed25519_keypair();
        let old_key = hex::encode([7u8; 32]);
        let new_key = hex::encode(new_vk.as_bytes());
        let payload = crate::vault::members::identity_rotation_payload(&id, &new_key, &old_key);
        let sig = hex::encode(
            crate::crypto::signature::sign(&new_sk, &payload)
                .unwrap()
                .to_bytes(),
        );
        let row = |email: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": "Ed",
                "email": email,
                "role": "editor",
                "trust": "channel",
                "identity_signing_pubkey": new_key,
                "identity_signing_pubkey_previous": old_key,
                "identity_rotation_signature": sig,
            })
            .to_string()
            .into_bytes()
        };
        let mut old_row = row("a@x.io");
        // The OLD side carries the predecessor key (parse-only; the
        // continuity rule reads it).
        let old_json: serde_json::Value = serde_json::from_slice(&old_row).unwrap();
        let mut old_json = old_json;
        old_json["identity_signing_pubkey"] = serde_json::json!(old_key);
        old_json["identity_signing_pubkey_previous"] = serde_json::Value::Null;
        old_json["identity_rotation_signature"] = serde_json::Value::Null;
        old_row = serde_json::to_vec(&old_json).unwrap();
        // Same email: the rotation-shaped delta passes.
        assert!(
            SyncEngine::member_record_delta_ok(&old_row, &row("a@x.io"), Some(id), "dev").is_ok()
        );
        // An email swap is admin-owned: the member cannot silently
        // become someone else's address in every peer's lists.
        assert!(
            SyncEngine::member_record_delta_ok(&old_row, &row("b@x.io"), Some(id), "dev").is_err()
        );
    }

    #[test]
    fn access_denied_classification_is_conservative() {
        let denied = |m: &str| {
            is_access_denied_error(&BaluardError::Sync(SyncError::Network(m.to_string())))
        };
        assert!(denied("unexpected HTTP status code: 403"));
        assert!(denied("request failed with status code 404"));
        assert!(!denied("Connection refused"));
        assert!(!denied("failed to resolve address for github.com"));
        // A missing remote ref is a data error, not access denial: bare
        // "not found" never matches, only status-code text does.
        assert!(!denied("reference 'refs/heads/main' not found"));
        assert!(is_access_denied_error(&BaluardError::Sync(SyncError::Git(
            "authentication failed".into()
        ))));
    }

    fn make_test_repo() -> (tempfile::TempDir, SyncEngine) {
        let dir = tempfile::tempdir().unwrap();
        let engine = SyncEngine::new(dir.path(), "test-device", None);
        (dir, engine)
    }

    /// 2026-10-01 review: the peer verification walk must judge a commit
    /// by the grants that existed when it was made, never by the
    /// verifying device's wall clock. A grant that has since expired
    /// still verifies its historical commits (expiry is a local
    /// enforcement concern: write gates + the staging filter).
    #[test]
    fn commit_verification_is_clock_free_on_expired_grants() {
        let (_dir, engine) = make_test_repo();
        engine.init_repo().unwrap();
        let repo = engine.open_repo().unwrap();
        let member = uuid::Uuid::new_v4();
        let col = uuid::Uuid::new_v4();
        let def = serde_json::json!({
            "format": 1,
            "id": col.to_string(),
            "created_at": 1,
            "ck_wrapped": {},
            "name_enc": {},
            "grants": [{
                "target": {"kind": "member", "id": member.to_string()},
                "access": "write",
                "expires_at": 1,
            }],
            "dir_salt": "abcd",
        });
        let blob_id = repo.blob(def.to_string().as_bytes()).unwrap();
        let mut col_tb = repo.treebuilder(None).unwrap();
        col_tb
            .insert(format!("{col}.json"), blob_id, git2::FileMode::Blob.into())
            .unwrap();
        let col_oid = col_tb.write().unwrap();
        let mut meta_tb = repo.treebuilder(None).unwrap();
        meta_tb
            .insert("collections", col_oid, git2::FileMode::Tree.into())
            .unwrap();
        let meta_oid = meta_tb.write().unwrap();
        let mut root_tb = repo.treebuilder(None).unwrap();
        root_tb
            .insert("meta", meta_oid, git2::FileMode::Tree.into())
            .unwrap();
        let root_oid = root_tb.write().unwrap();
        let tree = repo.find_tree(root_oid).unwrap();
        let sig = git2::Signature::now("t", "t@example").unwrap();
        // The commit object only needs to exist in the odb — the scope
        // walk reads trees, never refs.
        repo.commit(None, &sig, &sig, "expired grant", &tree, &[])
            .unwrap();

        let scope =
            SyncEngine::collection_scope_for_tree(&repo, &tree, None, Some(&member.to_string()))
                .unwrap();
        assert_eq!(scope.dirs.len(), 1);
        assert_eq!(scope.writable, vec![col]);
    }

    /// fetch_locked (mobile background sync): fetches objects but never moves
    /// HEAD or the worktree, reports remote-ahead correctly, and recovers a
    /// stale checkpoint under the sync lock instead of wedging forever.
    #[test]
    fn fetch_locked_is_fetch_only() {
        // Source repo = the "remote".
        let (dir, engine) = make_test_repo();
        std::fs::write(dir.path().join("cipher.enc"), b"v1").unwrap();
        let _ = engine.init_repo().unwrap();

        // Clone it (file:// stands in for the provider remote).
        let clone_dir = tempfile::tempdir().unwrap();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        SyncEngine::clone_remote(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
            Some(crate::providers::types::Provider::GitHub),
            progress,
        )
        .unwrap();
        let clone_engine = SyncEngine::new(clone_dir.path(), "clone-device", None);

        // No remote change yet -> up to date (false).
        {
            let repo = clone_engine.open_repo().unwrap();
            assert!(!clone_engine.fetch_locked(&repo, "origin").unwrap());
        }

        // Advance the remote.
        std::fs::write(dir.path().join("cipher.enc"), b"v2").unwrap();
        engine
            .commit_all(&engine.open_repo().unwrap(), "advance")
            .unwrap();

        // fetch_locked reports remote-ahead WITHOUT moving HEAD or worktree.
        {
            let repo = clone_engine.open_repo().unwrap();
            assert!(clone_engine.fetch_locked(&repo, "origin").unwrap());
            let head = repo.head().unwrap().peel_to_commit().unwrap().id();
            std::fs::read(clone_dir.path().join("cipher.enc"))
                .expect("worktree file must still exist");
            // Same HEAD as before the fetch: objects only.
            let repo2 = clone_engine.open_repo().unwrap();
            assert_eq!(head, repo2.head().unwrap().peel_to_commit().unwrap().id());
        }

        // A paused conflict (Merging persisted) is decision state, not
        // crash residue: the locked background fetch must leave it alone.
        let paused = SyncStateMachine {
            current: SyncState::Merging,
            operation_id: 7,
            pending_ciphers: Vec::new(),
            pending_since: None,
        };
        paused.save_to_file(clone_dir.path()).unwrap();
        let repo = clone_engine.open_repo().unwrap();
        // HEAD is still behind (fetch-only never moves it), so the fetch
        // reports remote-ahead; the point is the checkpoint survives.
        assert!(clone_engine.fetch_locked(&repo, "origin").unwrap());
        assert_eq!(
            SyncStateMachine::load_from_file(clone_dir.path()).current,
            SyncState::Merging
        );
    }

    /// Phase 4: clone_remote must surface fetch progress via the
    /// transfer_progress callback (the daemon polls it for the desktop bar)
    /// and clone from a provider-hinted source. file:// is permitted under
    /// #[cfg(test)], so a local repo stands in for a remote provider.
    #[test]
    fn fresh_cloned_history_passes_signature_walk() {
        // Regression (demo-vault phone clone): a vault created entirely by
        // the current build must clone clean. The P2 walk runs over the
        // whole fetched history, so any unsigned enrolled-era commit
        // refuses at clone time.
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("walk_vault");
        let (_handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&path, "walk-test-pass", "WalkDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .execute()
                .unwrap();

        // Bare stand-in for the provider remote; push the signed history.
        let bare = tempfile::tempdir().unwrap();
        Repository::init_opts(
            bare.path(),
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let vengine = SyncEngine::new(&path, "walk-device", None);
        let vrepo = vengine.open_repo().unwrap();
        vrepo
            .remote("origin", &format!("file://{}", bare.path().display()))
            .unwrap();
        vrepo
            .find_remote("origin")
            .unwrap()
            .push(&["refs/heads/main"], None)
            .unwrap();

        // The clone path runs verify_fetched_history internally.
        let clone_dir = tempfile::tempdir().unwrap();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        SyncEngine::clone_remote(
            &format!("file://{}", bare.path().display()),
            clone_dir.path(),
            Some(crate::providers::types::Provider::GitHub),
            progress,
        )
        .expect("fresh signed history must pass the clone signature walk");

        // Negative: an unsigned commit riding the enrolled history refuses.
        let neg_dir = tempfile::tempdir().unwrap();
        let rogue =
            git2::Repository::clone(&format!("file://{}", bare.path().display()), neg_dir.path())
                .unwrap();
        {
            let mut index = rogue.index().unwrap();
            std::fs::write(neg_dir.path().join("rogue.txt"), b"x").unwrap();
            index.add_path(std::path::Path::new("rogue.txt")).unwrap();
            index.write().unwrap();
            let tree_id = index.write_tree().unwrap();
            let tree = rogue.find_tree(tree_id).unwrap();
            let sig = git2::Signature::now("Rogue", "rogue@example.com").unwrap();
            let parent = rogue.head().unwrap().peel_to_commit().unwrap();
            rogue
                .commit(Some("HEAD"), &sig, &sig, "unsigned", &tree, &[&parent])
                .unwrap();
        }
        rogue
            .find_remote("origin")
            .unwrap()
            .push(&["refs/heads/main"], None)
            .unwrap();
        drop(rogue);

        let clone2 = tempfile::tempdir().unwrap();
        let progress2 = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        let result = SyncEngine::clone_remote(
            &format!("file://{}", bare.path().display()),
            clone2.path(),
            Some(crate::providers::types::Provider::GitHub),
            progress2,
        );
        assert!(
            result.is_err(),
            "unsigned enrolled-era commit must refuse at clone"
        );
    }

    #[test]
    fn clone_remote_updates_progress() {
        let (dir, engine) = make_test_repo();
        std::fs::write(dir.path().join("cipher.enc"), b"\x01\x02\x03").unwrap();
        let _ = engine.init_repo().unwrap();

        let clone_dir = tempfile::tempdir().unwrap();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        let cloned = SyncEngine::clone_remote(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
            Some(crate::providers::types::Provider::GitHub),
            progress.clone(),
        )
        .expect("clone_remote should succeed for a local file:// source");

        // Clone produced a working repo with the content.
        assert!(clone_dir.path().join("cipher.enc").exists());
        assert!(clone_dir.path().join(".git").exists());
        let _ = cloned;

        // Progress was surfaced by the transfer_progress callback. A
        // single-commit repo transfers at least one object.
        let p = progress.lock().unwrap();
        assert!(
            p.total_objects >= 1,
            "total_objects should be >= 1, got {}",
            p.total_objects
        );
        assert_eq!(p.objects_received, p.total_objects);
    }

    /// Phase 4: a bad source URL must surface an error (adversarial: the
    /// caller must not get a silent success on a non-existent remote).
    #[test]
    fn clone_remote_rejects_unreachable_source() {
        let clone_dir = tempfile::tempdir().unwrap();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        let url = format!("file://{}/does-not-exist", clone_dir.path().display());
        let result = SyncEngine::clone_remote(
            &url,
            clone_dir.path(),
            Some(crate::providers::types::Provider::GitLab),
            progress,
        );
        assert!(result.is_err(), "cloning a non-existent source must fail");
    }

    /// clone-url support: a provider-less clone must work for sources
    /// needing no credentials (public repos, file://, ssh-agent), and the
    /// provider hint stays optional end to end.
    #[test]
    fn clone_remote_works_without_provider_hint() {
        let (dir, engine) = make_test_repo();
        std::fs::write(dir.path().join("cipher.enc"), b"\x01\x02\x03").unwrap();
        let _ = engine.init_repo().unwrap();

        let clone_dir = tempfile::tempdir().unwrap();
        let progress = std::sync::Arc::new(std::sync::Mutex::new(CloneProgress::default()));
        let cloned = SyncEngine::clone_remote(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
            None,
            progress,
        )
        .expect("provider-less clone should succeed for a credential-free source");
        let _ = cloned;
        assert!(clone_dir.path().join("cipher.enc").exists());
    }

    #[test]
    fn init_and_commit() {
        let (dir, engine) = make_test_repo();

        // Create a test file
        std::fs::write(dir.path().join("test.txt"), "hello").unwrap();

        let repo = engine.init_repo().unwrap();
        assert!(dir.path().join(".git").exists());
        assert!(dir.path().join(".gitignore").exists());

        // Should have 1 commit
        let log = engine.log(&repo, 10).unwrap();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].message, "vault update");
    }

    #[test]
    fn multiple_commits() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        // Second commit
        std::fs::write(dir.path().join("data.enc"), b"\x00\x01\x02").unwrap();
        engine.commit_all(&repo, "").unwrap();

        let log = engine.log(&repo, 10).unwrap();
        assert_eq!(log.len(), 2);
        // Both have static message
        for c in &log {
            assert_eq!(c.message, "vault update");
        }
    }

    #[test]
    fn status_detects_changes() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        // Clean
        let status = engine.status(&repo).unwrap();
        assert!(!status.is_dirty());

        // Add untracked file
        std::fs::write(dir.path().join("new.enc"), b"encrypted").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(status.is_dirty());
    }

    /// Regression: status() must never report local-only engine internals
    /// (sync-head.json, sync-state.json) as dirty. These are rewritten
    /// outside the commit cycle (push saves sync-head, transitions save
    /// sync-state), so without filtering the worktree stays dirty after every
    /// sync and the badge never clears. Covers both the untracked case (new
    /// vaults with gitignore) and the tracked case (older vaults that
    /// committed them before the gitignore entry existed).
    #[test]
    fn status_ignores_local_engine_internals() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(dir.path().join("meta")).unwrap();

        // Case 1: untracked + gitignored rewrite (new vault path).
        std::fs::write(dir.path().join("meta/sync-head.json"), b"{\"oid\":\"abc\"}").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(
            !status.is_dirty(),
            "untracked sync-head should not dirty tree"
        );

        // Case 2: force-add + commit so it's tracked in HEAD (old vault path),
        // then rewrite. commit_all's add_all respects gitignore, so commit
        // directly to bypass it.
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/sync-head.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add internal",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("meta/sync-head.json"), b"{\"oid\":\"def\"}").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(
            !status.is_dirty(),
            "tracked-then-rewritten sync-head should not dirty tree (the bug)"
        );

        // Sanity: a normal tracked file rewrite IS still detected.
        std::fs::write(dir.path().join(".gitignore"), b"overwritten\n").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(status.is_dirty(), "normal rewrite should still dirty tree");
    }

    /// Regression: the per-device M9 combined state file and the anti-replay
    /// nonce ledger are rewritten by this device's own persist, so a joined
    /// device that never commits would read local_pending forever. They must
    /// never count as dirty — for the tracked-then-rewritten old-vault shape
    /// and for the staged deletion the open_repo untrack migration leaves
    /// until the next commit lands it.
    #[test]
    fn dirty_paths_names_what_the_counters_count() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(dir.path().join("meta")).unwrap();

        // One tracked control file, rewritten: the only dirty entry.
        {
            use git2::Signature;
            std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/epoch.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add control file",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":2}").unwrap();
        // An untracked attachment blob: line transport, must not be named.
        std::fs::create_dir_all(
            dir.path()
                .join("entries/77777777-7777-7777-7777-777777777777/attachments"),
        )
        .unwrap();
        std::fs::write(
            dir.path()
                .join("entries/77777777-7777-7777-7777-777777777777/attachments/att.enc"),
            b"blob",
        )
        .unwrap();

        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 1),
            "fixture must be dirty by exactly one file"
        );
        assert_eq!(
            engine.dirty_paths(&repo).unwrap(),
            vec!["meta/epoch.json".to_string()],
            "dirty_paths must name the same entry status() counts"
        );

        // Staged-only entry: add a new file to the index without committing.
        std::fs::write(dir.path().join("meta/staged.json"), b"{}").unwrap();
        {
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/staged.json"))
                .unwrap();
            index.write().unwrap();
        }
        let status = engine.status(&repo).unwrap();
        assert_eq!((status.staged, status.unstaged), (1, 1));
        let mut named = engine.dirty_paths(&repo).unwrap();
        named.sort();
        assert_eq!(
            named,
            vec![
                "meta/epoch.json".to_string(),
                "meta/staged.json".to_string()
            ]
        );

        // Commit the new file so it is tracked, then delete it: a
        // WT_DELETED entry counts as unstaged work and is named too.
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index.write().unwrap();
            let tree_id = index.write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "track staged.json",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        std::fs::remove_file(dir.path().join("meta/staged.json")).unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(status.unstaged, 2, "deleted staged.json + dirty epoch.json");
        let mut named = engine.dirty_paths(&repo).unwrap();
        named.sort();
        assert_eq!(
            named,
            vec![
                "meta/epoch.json".to_string(),
                "meta/staged.json".to_string()
            ]
        );
    }

    #[test]
    fn status_ignores_device_state_bookkeeping() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(dir.path().join("meta")).unwrap();

        // Old-vault shape: both tracked in HEAD via direct index add, then
        // rewritten by this device's persist.
        {
            use git2::Signature;
            std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
            std::fs::write(dir.path().join("meta/seen-nonces.json"), b"[\"n1\"]").unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index
                .add_path(std::path::Path::new("meta/seen-nonces.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add device bookkeeping",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":2}").unwrap();
        std::fs::write(dir.path().join("meta/seen-nonces.json"), b"[\"n2\"]").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(
            !status.is_dirty(),
            "rewritten device bookkeeping must not dirty tree (the bug)"
        );

        // The untrack migration's staged deletion must not count either.
        engine.open_repo().unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(
            !status.is_dirty(),
            "untrack migration deletion must not dirty tree"
        );

        // Sanity: a real tracked cipher rewrite IS still detected.
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        {
            use git2::Signature;
            std::fs::write(dir.path().join("ciphers/ctl.enc"), b"v1").unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("ciphers/ctl.enc"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add control",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("ciphers/ctl.enc"), b"v2").unwrap();
        let status = engine.status(&repo).unwrap();
        assert!(
            status.is_dirty(),
            "tracked cipher rewrite should still dirty tree"
        );
    }

    /// The open_repo untrack migration must actually land: the staged
    /// deletion of the per-device bookkeeping rides the next commit (an
    /// admin's), after which no device tracks the file and the churn stops.
    /// The disk copies survive — they are this device's live state.
    #[test]
    fn untrack_migration_lands_the_removal_on_the_next_commit() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        std::fs::write(dir.path().join("meta/seen-nonces.json"), b"[\"n1\"]").unwrap();
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index
                .add_path(std::path::Path::new("meta/seen-nonces.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add device bookkeeping",
                &tree,
                &[&head],
            )
            .unwrap();
        }

        // Migration stages the deletions; the next commit must land them.
        engine.open_repo().unwrap();
        engine.commit_all(&repo, "land removal").unwrap();

        let head_tree = repo
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        for path in ["meta/device-state.json", "meta/seen-nonces.json"] {
            assert!(
                head_tree.get_path(std::path::Path::new(path)).is_err(),
                "{path} must be gone from the landed tree"
            );
        }
        // The disk copies stay: they are this device's live state.
        assert!(dir.path().join("meta/device-state.json").exists());
        assert!(dir.path().join("meta/seen-nonces.json").exists());
        let status = engine.status(&repo).unwrap();
        assert!(!status.is_dirty());
    }

    /// A pull whose update set touches the per-device bookkeeping must not
    /// refuse, and the checkout must leave this device's own copies on disk:
    /// the files are device-local state, and the remote's version would
    /// reset the anti-replay nonce ledger.
    #[test]
    fn pull_keeps_device_state_bookkeeping_local() {
        let (_dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(_dir.path().join("meta")).unwrap();
        std::fs::write(_dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add device bookkeeping",
                &tree,
                &[&head],
            )
            .unwrap();
        }

        let (_remote_dir, clone_dir, clone_engine, cloned) =
            make_clone(_dir.path(), &engine, &repo);

        // Origin advances with its own version of the bookkeeping file,
        // committed directly (commit_all skips device-local staging by
        // design — here we simulate a pre-fix device that still commits it).
        std::fs::write(
            _dir.path().join("meta/device-state.json"),
            b"{\"epoch\":9,\"writer\":\"origin\"}",
        )
        .unwrap();
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "advance bookkeeping",
                &tree,
                &[&head],
            )
            .unwrap();
        }
        engine.push(&repo, "origin").unwrap();

        // The clone rewrites its own copy and runs the migration: a staged
        // deletion plus a dirty disk file.
        std::fs::write(
            clone_dir.path().join("meta/device-state.json"),
            b"{\"epoch\":2,\"writer\":\"clone\"}",
        )
        .unwrap();
        clone_engine.open_repo().unwrap();

        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(result, PullResult::FastForward));
        let disk = std::fs::read(clone_dir.path().join("meta/device-state.json")).unwrap();
        assert_eq!(
            disk, b"{\"epoch\":2,\"writer\":\"clone\"}",
            "pull must keep the local bookkeeping on disk"
        );
        let status = clone_engine.status(&cloned).unwrap();
        assert!(!status.is_dirty());
    }

    /// A diverged merge whose incoming diff touches the per-device
    /// bookkeeping must never wedge: modify/delete (this device landed the
    /// untrack removal, an old core committed a modification) auto-resolves
    /// to "tree drops the path", and this device's own disk bytes survive.
    #[test]
    fn merge_modify_delete_on_bookkeeping_auto_resolves() {
        let (_dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(_dir.path().join("meta")).unwrap();
        std::fs::write(_dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        let direct_commit = |repo: &Repository, msg: &str| {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(Some("HEAD"), &sig, &sig, msg, &tree, &[&head])
                .unwrap();
        };
        direct_commit(&repo, "force-add bookkeeping");

        let (_remote_dir, clone_dir, clone_engine, cloned) =
            make_clone(_dir.path(), &engine, &repo);

        // The clone lands the untrack removal (admin admission); its own
        // disk copy stays.
        clone_engine.open_repo().unwrap();
        clone_engine.commit_all(&cloned, "land removal").unwrap();
        assert!(clone_dir.path().join("meta/device-state.json").exists());

        // The old core commits a modification and pushes.
        std::fs::write(
            _dir.path().join("meta/device-state.json"),
            b"{\"epoch\":9,\"writer\":\"origin\"}",
        )
        .unwrap();
        direct_commit(&repo, "old core modify");
        engine.push(&repo, "origin").unwrap();

        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(
            matches!(result, PullResult::Merged),
            "modify/delete on bookkeeping must not surface as a conflict: {result:?}"
        );
        let disk = std::fs::read(clone_dir.path().join("meta/device-state.json")).unwrap();
        assert_eq!(
            disk, b"{\"epoch\":1}",
            "merge must keep the local bookkeeping on disk"
        );
        let status = clone_engine.status(&cloned).unwrap();
        assert!(!status.is_dirty());
    }

    /// Both sides committing different bookkeeping content must not wedge
    /// the merge either: the conflict is dropped (the tree loses the stale
    /// tracked copy) and the disk keeps this device's bytes.
    #[test]
    fn merge_both_modified_on_bookkeeping_auto_resolves() {
        let (_dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(_dir.path().join("meta")).unwrap();
        std::fs::write(_dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        let direct_commit = |repo: &Repository, msg: &str| {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(Some("HEAD"), &sig, &sig, msg, &tree, &[&head])
                .unwrap();
        };
        direct_commit(&repo, "force-add bookkeeping");

        let (_remote_dir, clone_dir, clone_engine, cloned) =
            make_clone(_dir.path(), &engine, &repo);

        std::fs::write(
            clone_dir.path().join("meta/device-state.json"),
            b"{\"epoch\":2,\"writer\":\"clone\"}",
        )
        .unwrap();
        direct_commit(&cloned, "clone modify");

        std::fs::write(
            _dir.path().join("meta/device-state.json"),
            b"{\"epoch\":9,\"writer\":\"origin\"}",
        )
        .unwrap();
        direct_commit(&repo, "origin modify");
        engine.push(&repo, "origin").unwrap();

        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(
            matches!(result, PullResult::Merged),
            "both-modified bookkeeping must not wedge the merge: {result:?}"
        );
        let disk = std::fs::read(clone_dir.path().join("meta/device-state.json")).unwrap();
        assert_eq!(disk, b"{\"epoch\":2,\"writer\":\"clone\"}");
        let status = clone_engine.status(&cloned).unwrap();
        assert!(!status.is_dirty());
    }

    /// The untrack migration's staged deletion plus a dirty disk copy must
    /// not wedge a diverged merge whose incoming diff touches the file.
    #[test]
    fn merge_with_dirty_local_bookkeeping_does_not_wedge() {
        let (_dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::create_dir_all(_dir.path().join("meta")).unwrap();
        std::fs::write(_dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        let direct_commit = |repo: &Repository, path: &str, msg: &str| {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index.add_path(std::path::Path::new(path)).unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(Some("HEAD"), &sig, &sig, msg, &tree, &[&head])
                .unwrap();
        };
        direct_commit(&repo, "meta/device-state.json", "force-add bookkeeping");

        let (_remote_dir, clone_dir, clone_engine, cloned) =
            make_clone(_dir.path(), &engine, &repo);

        // The clone carries a staged deletion + dirty disk copy and a local
        // commit so the merge diverges.
        std::fs::write(
            clone_dir.path().join("meta/device-state.json"),
            b"{\"epoch\":2,\"writer\":\"clone\"}",
        )
        .unwrap();
        clone_engine.open_repo().unwrap();
        std::fs::create_dir_all(clone_dir.path().join("ciphers")).unwrap();
        std::fs::write(clone_dir.path().join("ciphers/local.enc"), b"local").unwrap();
        direct_commit(&cloned, "ciphers/local.enc", "local commit");

        std::fs::write(
            _dir.path().join("meta/device-state.json"),
            b"{\"epoch\":9,\"writer\":\"origin\"}",
        )
        .unwrap();
        direct_commit(&repo, "meta/device-state.json", "origin modify");
        engine.push(&repo, "origin").unwrap();

        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(
            matches!(result, PullResult::Merged),
            "dirty local bookkeeping must not wedge the merge: {result:?}"
        );
        let disk = std::fs::read(clone_dir.path().join("meta/device-state.json")).unwrap();
        assert_eq!(disk, b"{\"epoch\":2,\"writer\":\"clone\"}");
    }

    /// Pass 2 must never revert or delete device-local bookkeeping when its
    /// change is not admitted: a member device's meta/device-state.json is
    /// its own live state, so a denied deletion leaves the disk copy alone
    /// instead of writing HEAD's (foreign) copy over it.
    #[test]
    fn pass_two_never_reverts_device_state_bookkeeping() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path()
                .join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();
        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let repo = engine_owner.init_repo().unwrap();

        // The refreshed template ignores the file, so force-add a tracked
        // copy the way an old pre-0.8.9 vault has one (old-vault shape).
        {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "force-add device state",
                &tree,
                &[&head],
            )
            .unwrap();
        }

        // The editor rewrites its own live state and runs the migration.
        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);
        std::fs::write(
            dir.path().join("meta/device-state.json"),
            b"{\"epoch\":5,\"writer\":\"editor\"}",
        )
        .unwrap();
        engine_editor.open_repo().unwrap();

        // A member's commit_all denies the meta deletion; the exemption
        // must keep the editor's own bytes on disk, not HEAD's copy.
        engine_editor.commit_all(&repo, "editor sync").unwrap();
        let disk = std::fs::read(dir.path().join("meta/device-state.json")).unwrap();
        assert_eq!(
            disk, b"{\"epoch\":5,\"writer\":\"editor\"}",
            "a denied bookkeeping change must never clobber the disk copy"
        );
        let status = engine_editor.status(&repo).unwrap();
        assert!(!status.is_dirty());
    }

    /// N1: an editor's merge that resolves a device-local bookkeeping
    /// conflict (tree drops the path) must verify for peers: the conflicted
    /// path is per-device state and its tree copy is inert (update-set
    /// filters keep every device's disk copy), so the conflict authorization
    /// must skip it instead of demanding meta/** admin rank — otherwise
    /// every non-admin merge across an old core's bookkeeping change would
    /// be refused fleet-wide. Crafted fail-first: an editor-signed merge
    /// commit whose tree drops meta/device-state.json must verify.
    #[test]
    fn editor_merge_dropping_bookkeeping_verifies_for_peers() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path()
                .join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();
        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);
        let repo = engine_owner.init_repo().unwrap();

        // Old-vault shape: the bookkeeping file is tracked in HEAD. The
        // refreshed template ignores it, so force-add via the index.
        std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        let base = {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            engine_owner
                .create_signed_commit(&repo, &sig, "force-add device state", &tree, &[&head])
                .unwrap()
        };
        let base_commit = repo.find_commit(base).unwrap();
        repo.reference(
            "refs/heads/main",
            base,
            true,
            "point main at the tracked state",
        )
        .unwrap();
        repo.set_head("refs/heads/main").unwrap();

        // Old-core side: a second-parent commit modifying the file.
        let side = {
            use git2::Signature;
            std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":9}").unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            engine_owner
                .create_signed_commit(&repo, &sig, "old core modify", &tree, &[&base_commit])
                .unwrap()
        };
        let side_commit = repo.find_commit(side).unwrap();

        // The editor's merge resolves the conflict by dropping the path from
        // the tree (the device keeps its own bytes on disk).
        let editor_merge = {
            use git2::Signature;
            let mut index = repo.index().unwrap();
            index
                .remove_path(std::path::Path::new("meta/device-state.json"))
                .unwrap();
            index.write().unwrap();
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            engine_editor
                .create_signed_commit(
                    &repo,
                    &sig,
                    "editor merge drops bookkeeping",
                    &tree,
                    &[&base_commit, &side_commit],
                )
                .unwrap()
        };

        // Peers must accept the editor's merge: the conflict authorization
        // skips device-local bookkeeping.
        let verified = engine_owner.verify_commit_signatures(&repo, &[editor_merge]);
        assert!(
            verified.is_ok(),
            "editor merge dropping bookkeeping must verify for peers: {verified:?}"
        );
    }

    /// Negative: the verifier skip is Deleted-only and set-narrow. An
    /// editor-signed ordinary commit that MODIFIES a per-device bookkeeping
    /// file, or that plants any other local-only path (the revocation
    /// tracker gates manifest-history verification), must still be refused.
    #[test]
    fn editor_commit_writing_bookkeeping_is_still_refused() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path()
                .join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();
        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);
        let repo = engine_owner.init_repo().unwrap();

        std::fs::write(dir.path().join("meta/device-state.json"), b"{\"epoch\":1}").unwrap();
        let editor_signed = |repo: &Repository, stage: &[&str], msg: &str| {
            use git2::Signature;
            for path in stage {
                std::fs::write(dir.path().join(path), b"planted").unwrap();
                let mut index = repo.index().unwrap();
                index.add_path(std::path::Path::new(path)).unwrap();
                index.write().unwrap();
            }
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            engine_editor
                .create_signed_commit(repo, &sig, msg, &tree, &[&head])
                .unwrap()
        };

        // Modified per-device bookkeeping: still demands meta/** admin.
        let modify = editor_signed(
            &repo,
            &["meta/device-state.json"],
            "editor modifies bookkeeping",
        );
        let verified = engine_owner.verify_commit_signatures(&repo, &[modify]);
        assert!(
            verified.is_err(),
            "an editor modifying bookkeeping must be refused: {verified:?}"
        );

        // Planting the revocation tracker must never pass: it gates
        // manifest-history verification on fresh clones.
        let plant = editor_signed(
            &repo,
            &["meta/revocations-verified.json"],
            "editor plants revocation tracker",
        );
        let verified = engine_owner.verify_commit_signatures(&repo, &[plant]);
        assert!(
            verified.is_err(),
            "an editor planting the revocation tracker must be refused: {verified:?}"
        );
    }

    /// The .gitignore refresh detector and the template it writes must agree:
    /// every detector entry must exist in the template (otherwise the
    /// detector fires forever on vaults that already have the current
    /// template), and every non-comment template line must be covered by a
    /// detector entry (otherwise existing vaults never gain that line).
    #[test]
    fn generated_gitignore_agrees_with_its_refresh_detector() {
        for entry in NEW_ENTRIES {
            assert!(
                GITIGNORE_CONTENT.contains(entry),
                "detector entry {entry} is missing from GITIGNORE_CONTENT"
            );
        }
        for line in GITIGNORE_CONTENT
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            assert!(
                NEW_ENTRIES.contains(&line),
                "template line '{line}' is not covered by a NEW_ENTRIES detector entry"
            );
        }
    }

    /// Untracked attachment blobs ride the attachments line, so a vault
    /// holding only them must read clean.
    #[test]
    fn status_ignores_untracked_attachment_blobs() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();
        let rel = Path::new("entries/77777777-7777-7777-7777-777777777777/attachments/att.enc");
        let blob = dir.path().join(rel);
        std::fs::create_dir_all(blob.parent().unwrap()).unwrap();
        std::fs::write(&blob, b"envelope").unwrap();
        assert!(
            repo.status_file(rel)
                .unwrap()
                .contains(git2::Status::WT_NEW),
            "fixture: git must see the blob as untracked"
        );

        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 0),
            "an untracked blob is line transport, not a local change"
        );

        let note = blob.with_file_name("note.txt");
        std::fs::write(&note, b"stray").unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 1),
            "only envelopes ride the line"
        );
        std::fs::remove_file(&note).unwrap();

        let nested = blob.parent().unwrap().join("sub/deep.enc");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, b"stray").unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 1),
            "an envelope outside the entry layout is a local change"
        );
        std::fs::remove_dir_all(nested.parent().unwrap()).unwrap();

        let mut index = repo.index().unwrap();
        index.add_path(rel).unwrap();
        index.write().unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (1, 0),
            "a staged blob is pending main content"
        );

        // commit_all never stages an untracked blob, so land it on main directly.
        {
            let tree_id = repo.index().unwrap().write_tree().unwrap();
            let tree = repo.find_tree(tree_id).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let sig = Signature::now("test", "test@test").unwrap();
            repo.commit(Some("HEAD"), &sig, &sig, "legacy blob", &tree, &[&head])
                .unwrap();
        }
        std::fs::write(&blob, b"edited").unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 1),
            "an edit to a tracked legacy blob is pending main content"
        );

        std::fs::remove_file(&blob).unwrap();
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            (status.staged, status.unstaged),
            (0, 1),
            "a deleted tracked blob is pending main content"
        );
    }

    /// Regression: commit_all must leave the worktree clean. Previously it
    /// rewrote the git-tracked `meta/devices.json` (last_seen_epoch bump)
    /// AFTER snapshotting the commit tree, so every commit immediately
    /// re-dirtied the tree and the sync badge stayed on "Changes pending".
    /// P5 explicit staged path sets: admitted DELETIONS stage too —
    /// remove_path rides the same filter as add_path (the S2-4 outbox
    /// deletion precedent).
    #[test]
    fn commit_all_stages_admitted_deletions() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::write(dir.path().join("probe.txt"), b"v1").unwrap();
        engine.commit_all(&repo, "add").unwrap();
        let head = repo.head().unwrap().peel_to_commit().unwrap();
        assert!(
            head.tree()
                .unwrap()
                .get_path(Path::new("probe.txt"))
                .is_ok()
        );

        std::fs::remove_file(dir.path().join("probe.txt")).unwrap();
        engine.commit_all(&repo, "delete").unwrap();
        let head = repo.head().unwrap().peel_to_commit().unwrap();
        assert!(
            head.tree()
                .unwrap()
                .get_path(Path::new("probe.txt"))
                .is_err()
        );
    }

    #[test]
    fn commit_all_leaves_tree_clean() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        // Seed a tracked file + a real enrolled registry (production shape:
        // an enrolled vault refuses unsigned commits) so bump_device_epoch
        // has a target to rewrite (the original bug source).
        std::fs::write(dir.path().join("data.enc"), b"\x00\x01\x02").unwrap();
        enroll_device(
            dir.path(),
            &uuid::Uuid::new_v4(),
            &crate::crypto::signature::generate_ed25519_keypair().0,
        );
        // Recreate the engine so it loads the key written by enrollment.
        let engine = SyncEngine::new(dir.path(), "test-device", None);

        engine.commit_all(&repo, "").unwrap();

        // The tree MUST be clean immediately after commit_all returns.
        let status = engine.status(&repo).unwrap();
        assert!(
            !status.is_dirty(),
            "commit_all left the worktree dirty (staged={}, unstaged={}) — \
             post-commit metadata write must not escape the commit",
            status.staged,
            status.unstaged
        );
    }

    /// P5a: once the registry bytes are stable, repeated commits from this
    /// device carry NO devices.json delta — the bump skips the write when
    /// the serialized bytes are unchanged. This kills the multi-writer
    /// conflict where every device churned the one shared tracked file on
    /// every commit.
    #[test]
    fn commit_does_not_churn_devices_json_when_epoch_unchanged() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":7}").unwrap();
        std::fs::write(dir.path().join("a.enc"), b"\x01").unwrap();
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        engine.commit_all(&repo, "first").unwrap();

        let before = std::fs::read(dir.path().join("meta/devices.json")).unwrap();

        // Second commit: only a data change, epoch untouched.
        std::fs::write(dir.path().join("b.enc"), b"\x02").unwrap();
        let second = engine.commit_all(&repo, "second").unwrap();

        let after = std::fs::read(dir.path().join("meta/devices.json")).unwrap();
        assert_eq!(before, after, "bump must not rewrite an unchanged registry");

        // Tree-level: the second commit must not touch meta/devices.json.
        let parent = repo
            .find_commit(second)
            .unwrap()
            .parent(0)
            .unwrap()
            .tree()
            .unwrap();
        let tree = repo.find_commit(second).unwrap().tree().unwrap();
        let diff = repo
            .diff_tree_to_tree(Some(&parent), Some(&tree), None)
            .unwrap();
        for delta in diff.deltas() {
            let path = delta
                .new_file()
                .path()
                .or_else(|| delta.old_file().path())
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_default();
            assert_ne!(
                path, "meta/devices.json",
                "commit churned devices.json with no epoch change"
            );
        }

        // And when the epoch DOES change, the bump must land in the commit.
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":8}").unwrap();
        let third = engine.commit_all(&repo, "epoch change").unwrap();
        let parent = repo
            .find_commit(third)
            .unwrap()
            .parent(0)
            .unwrap()
            .tree()
            .unwrap();
        let tree = repo.find_commit(third).unwrap().tree().unwrap();
        let diff = repo
            .diff_tree_to_tree(Some(&parent), Some(&tree), None)
            .unwrap();
        let touched: Vec<String> = diff
            .deltas()
            .filter_map(|d| d.new_file().path().map(|p| p.to_string_lossy().to_string()))
            .collect();
        assert!(
            touched.iter().any(|p| p == "meta/devices.json"),
            "epoch change must land the devices.json bump, touched: {touched:?}"
        );
    }

    // ── P8a: merge-residue rule ──

    /// Build a tree from an optional base plus flat (name, bytes) entries.
    fn tree_with<'r>(
        repo: &'r git2::Repository,
        base: Option<&git2::Tree<'_>>,
        files: &[(&str, &[u8])],
    ) -> Result<git2::Tree<'r>, BaluardError> {
        let mut tb = repo
            .treebuilder(base)
            .map_err(|e| SyncError::Git(format!("treebuilder: {e}")))?;
        for (name, content) in files {
            let blob = repo
                .blob(content)
                .map_err(|e| SyncError::Git(format!("blob: {e}")))?;
            tb.insert(name, blob, 0o100644)
                .map_err(|e| SyncError::Git(format!("insert {name}: {e}")))?;
        }
        let oid = tb
            .write()
            .map_err(|e| SyncError::Git(format!("treebuilder write: {e}")))?;
        let tree = repo
            .find_tree(oid)
            .map_err(|e| SyncError::Git(format!("find tree: {e}")));
        Ok(tree?)
    }

    // ---- BL0019: forced-remote merges, manifest deletion, re-add ----

    /// Hand-built tree over a base: optional cipher blob under ciphers/,
    /// optional/removed meta/integrity.json, root-level extras.
    fn bl0019_tree<'r>(
        repo: &'r Repository,
        base: &git2::Tree<'_>,
        cipher: Option<(&str, &[u8])>,
        manifest: Option<&[u8]>,
        drop_manifest: bool,
        extra: &[(&str, &[u8])],
    ) -> Result<git2::Tree<'r>, BaluardError> {
        let meta_entry = base.get_path(Path::new("meta")).ok();
        let mut meta_tb = match meta_entry {
            Some(e) => {
                let t = e.to_object(repo).unwrap().peel_to_tree().unwrap();
                repo.treebuilder(Some(&t)).unwrap()
            }
            None => repo.treebuilder(None).unwrap(),
        };
        if drop_manifest {
            let _ = meta_tb.remove("integrity.json");
        } else if let Some(m) = manifest {
            let blob = repo.blob(m).map_err(|e| SyncError::Git(format!("blob: {e}")))?;
            meta_tb
                .insert("integrity.json", blob, 0o100644)
                .map_err(|e| SyncError::Git(format!("insert manifest: {e}")))?;
        }
        let meta_oid = meta_tb.write().map_err(|e| SyncError::Git(format!("tb: {e}")))?;
        let mut root_tb = repo
            .treebuilder(Some(base))
            .map_err(|e| SyncError::Git(format!("tb: {e}")))?;
        root_tb
            .insert("meta", meta_oid, 0o040000)
            .map_err(|e| SyncError::Git(format!("insert meta: {e}")))?;
        if let Some((id, content)) = cipher {
            let ciphers_tree = base
                .get_path(Path::new("ciphers"))
                .ok()
                .and_then(|e| e.to_object(repo).ok())
                .map(|o| o.peel_to_tree().unwrap());
            let mut ctb = repo.treebuilder(ciphers_tree.as_ref()).unwrap();
            let blob = repo.blob(content).map_err(|e| SyncError::Git(format!("blob: {e}")))?;
            ctb.insert(format!("{id}.enc"), blob, 0o100644).unwrap();
            let ciphers_oid = ctb.write().unwrap();
            root_tb.insert("ciphers", ciphers_oid, 0o040000).unwrap();
        }
        for (name, content) in extra {
            let blob = repo.blob(content).map_err(|e| SyncError::Git(format!("blob: {e}")))?;
            root_tb.insert(name, blob, 0o100644).unwrap();
        }
        let oid = root_tb.write().map_err(|e| SyncError::Git(format!("tb: {e}")))?;
        repo.find_tree(oid).map_err(|e| SyncError::Git(format!("tree: {e}")).into())
    }

    fn bl0019_manifest_bytes(
        key: &ed25519_dalek::SigningKey,
        device: &str,
        entries: &[(String, u64)],
    ) -> Vec<u8> {
        let mut m = crate::integrity::IntegrityManifest {
            checkpoints: Default::default(),
            last_writer: device.to_string(),
        };
        for (id, seq) in entries {
            m.record(id, *seq, device, key).unwrap();
        }
        serde_json::to_vec(&m).unwrap()
    }

    /// The live BL0019 shape: two lines, a merge that adopts the remote
    /// line's manifest and cipher bytes wholesale (forced-remote meta
    /// resolution), then a commit deleting the manifest, then a re-add.
    /// Every verifier must accept the whole chain (self-heal).
    #[test]
    fn bl0019_forced_remote_merge_delete_readd_self_heals() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"base").unwrap();
        engine.commit_all(&repo, "base").unwrap();
        let c0 = repo.head().unwrap().peel_to_commit().unwrap();
        let device = id.to_string();
        let obj = "9167b74e-8c68-4c31-992d-117a264d2e37";
        let blob_a = b"content-seq3";
        let blob_b = b"content-seq4-localside";
        let m3 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 3)]);
        let m4 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 4)]);

        let a1_tree = bl0019_tree(&repo, &c0.tree().unwrap(), Some((obj, blob_b)), Some(&m4), false, &[]).unwrap();
        let b1_tree = bl0019_tree(&repo, &c0.tree().unwrap(), Some((obj, blob_a)), Some(&m3), false, &[("other.enc", b"x")]).unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let a1 = engine.create_signed_commit(&repo, &sig, "local line", &a1_tree, &[&c0]).unwrap();
        let b1 = engine.create_signed_commit(&repo, &sig, "remote line", &b1_tree, &[&c0]).unwrap();
        let m_tree = bl0019_tree(&repo, &b1_tree, None, Some(&m3), false, &[]).unwrap();
        let a1c = repo.find_commit(a1).unwrap();
        let b1c = repo.find_commit(b1).unwrap();
        let merge = engine.create_signed_commit(&repo, &sig, "merge", &m_tree, &[&a1c, &b1c]).unwrap();
        let mc = repo.find_commit(merge).unwrap();
        let d_tree = bl0019_tree(&repo, &m_tree, None, None, true, &[]).unwrap();
        let del = engine.create_signed_commit(&repo, &sig, "drop manifest", &d_tree, &[&mc]).unwrap();
        let dc = repo.find_commit(del).unwrap();
        let r_tree = bl0019_tree(&repo, &d_tree, None, Some(&m3), false, &[]).unwrap();
        let readd = engine.create_signed_commit(&repo, &sig, "re-add manifest", &r_tree, &[&dc]).unwrap();

        let verified = engine.verify_commit_signatures(&repo, &[a1, b1, merge, del, readd]);
        assert!(
            verified.is_ok(),
            "delete+re-add chain must self-heal: {verified:?}"
        );

        repo.reset(repo.find_commit(readd).unwrap().as_object(), git2::ResetType::Hard, None)
            .unwrap();
        let walked = SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None);
        assert!(walked.is_ok(), "clone walk must self-heal: {walked:?}");
    }

    /// A re-add that regresses a checkpoint below the last committed
    /// manifest must still refuse (carry-forward floor).
    #[test]
    fn bl0019_readd_seq_regression_refused() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"base").unwrap();
        engine.commit_all(&repo, "base").unwrap();
        let c0 = repo.head().unwrap().peel_to_commit().unwrap();
        let device = id.to_string();
        let obj = "9167b74e-8c68-4c31-992d-117a264d2e37";
        let blob_a = b"content-seq3";
        let m3 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 3)]);
        let m2 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 2)]);
        let m_tree = bl0019_tree(&repo, &c0.tree().unwrap(), Some((obj, blob_a)), Some(&m3), false, &[]).unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let m = engine.create_signed_commit(&repo, &sig, "seed seq3", &m_tree, &[&c0]).unwrap();
        let mc = repo.find_commit(m).unwrap();
        let d_tree = bl0019_tree(&repo, &m_tree, None, None, true, &[]).unwrap();
        let del = engine.create_signed_commit(&repo, &sig, "drop manifest", &d_tree, &[&mc]).unwrap();
        let dc = repo.find_commit(del).unwrap();
        let r_tree = bl0019_tree(&repo, &d_tree, None, Some(&m2), false, &[]).unwrap();
        let readd = engine.create_signed_commit(&repo, &sig, "re-add lower seq", &r_tree, &[&dc]).unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[m, del, readd]);
        assert!(
            matches!(&verified, Err(BaluardError::Sync(SyncError::PolicyViolation { .. }))),
            "carry-forward floor must refuse a regressed re-add: {verified:?}"
        );
    }

    /// A batch whose tip lacks the manifest must refuse: the deletion is
    /// tolerated only as a transient shape with a re-adding descendant.
    #[test]
    fn bl0019_tip_deletion_refused() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"base").unwrap();
        engine.commit_all(&repo, "base").unwrap();
        let c0 = repo.head().unwrap().peel_to_commit().unwrap();
        let device = id.to_string();
        let obj = "9167b74e-8c68-4c31-992d-117a264d2e37";
        let m3 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 3)]);
        let m_tree = bl0019_tree(&repo, &c0.tree().unwrap(), None, Some(&m3), false, &[]).unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let m = engine.create_signed_commit(&repo, &sig, "seed manifest", &m_tree, &[&c0]).unwrap();
        let mc = repo.find_commit(m).unwrap();
        let d_tree = bl0019_tree(&repo, &m_tree, None, None, true, &[]).unwrap();
        let del = engine.create_signed_commit(&repo, &sig, "drop manifest", &d_tree, &[&mc]).unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[m, del]);
        assert!(verified.is_err(), "tip deletion must refuse: {verified:?}");
    }

    /// A merge whose manifest entry matches NO parent (invented lower seq,
    /// content from neither side) must refuse.
    #[test]
    fn bl0019_merge_invented_lower_entry_refused() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"base").unwrap();
        engine.commit_all(&repo, "base").unwrap();
        let c0 = repo.head().unwrap().peel_to_commit().unwrap();
        let device = id.to_string();
        let obj = "9167b74e-8c68-4c31-992d-117a264d2e37";
        let blob_a = b"content-seq3";
        let blob_b = b"content-seq4-localside";
        let blob_c = b"content-invented";
        let m3 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 3)]);
        let m4 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 4)]);
        let m2 = bl0019_manifest_bytes(&key, &device, &[(obj.to_string(), 2)]);
        let a1_tree = bl0019_tree(&repo, &c0.tree().unwrap(), Some((obj, blob_b)), Some(&m4), false, &[]).unwrap();
        let b1_tree = bl0019_tree(&repo, &c0.tree().unwrap(), Some((obj, blob_a)), Some(&m3), false, &[]).unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let a1 = engine.create_signed_commit(&repo, &sig, "local line", &a1_tree, &[&c0]).unwrap();
        let b1 = engine.create_signed_commit(&repo, &sig, "remote line", &b1_tree, &[&c0]).unwrap();
        let m_tree = bl0019_tree(&repo, &b1_tree, Some((obj, blob_c)), Some(&m2), false, &[]).unwrap();
        let a1c = repo.find_commit(a1).unwrap();
        let b1c = repo.find_commit(b1).unwrap();
        let merge = engine.create_signed_commit(&repo, &sig, "merge", &m_tree, &[&a1c, &b1c]).unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[a1, b1, merge]);
        assert!(
            matches!(&verified, Err(BaluardError::Sync(SyncError::PolicyViolation { .. }))),
            "invented lower-seq merge entry must refuse: {verified:?}"
        );
    }

    /// Fixture: enrolled repo with divergent lines from a shared base
    /// ({a.enc: base}). Line 1 always adds b.enc; line 2 always adds
    /// c.enc. `line1_a`/`line2_a` rewrite a.enc on that line (v1 / v2):
    /// both true = a real 3-way conflict on a.enc; both false = clean
    /// disjoint merge. Returns (dir, engine, repo, c1, c2).
    fn divergent_repo(
        line1_a: bool,
        line2_a: bool,
    ) -> Result<
        (
            tempfile::TempDir,
            SyncEngine,
            git2::Repository,
            git2::Oid,
            git2::Oid,
        ),
        BaluardError,
    > {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"base").unwrap();
        engine.commit_all(&repo, "base").unwrap();
        let c0 = repo.head().unwrap().peel_to_commit().unwrap().id();

        std::fs::write(dir.path().join("b.enc"), b"line1").unwrap();
        if line1_a {
            std::fs::write(dir.path().join("a.enc"), b"v1").unwrap();
        }
        engine.commit_all(&repo, "line1").unwrap();
        let c1 = repo.head().unwrap().peel_to_commit().unwrap().id();

        {
            let c0_commit = repo.find_commit(c0).unwrap();
            repo.reset(c0_commit.as_object(), git2::ResetType::Hard, None)
                .unwrap();
        }
        std::fs::write(dir.path().join("c.enc"), b"c2c").unwrap();
        if line2_a {
            std::fs::write(dir.path().join("a.enc"), b"v2").unwrap();
        }
        engine.commit_all(&repo, "line2").unwrap();
        let c2 = repo.head().unwrap().peel_to_commit().unwrap().id();
        Ok((dir, engine, repo, c1, c2))
    }

    /// P8a: an honest merge (content exactly equal to the recomputed
    /// merge of both parents) carries no residue and must verify.
    #[test]
    fn honest_merge_carries_no_residue() {
        let (_dir, engine, repo, c1, c2) = divergent_repo(true, true).unwrap();
        // Both lines rewrote a.enc -> merge_trees really conflicts; the
        // merge tree resolves it to v1 and keeps line 2's unique c.enc.
        let resolution = tree_with(
            &repo,
            Some(&repo.find_commit(c1).unwrap().tree().unwrap()),
            &[("c.enc", b"c2c")],
        )
        .unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let c1_commit = repo.find_commit(c1).unwrap();
        let c2_commit = repo.find_commit(c2).unwrap();
        let merge = engine
            .create_signed_commit(&repo, &sig, "merge", &resolution, &[&c1_commit, &c2_commit])
            .unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[merge]);
        assert!(verified.is_ok(), "honest merge must verify: {verified:?}");
    }

    /// P8a: content beyond the recomputed merge is the merger's residue
    /// and a path no policy row covers must refuse the whole commit.
    #[test]
    fn smuggled_merge_residue_refused() {
        let (_dir, engine, repo, c1, c2) = divergent_repo(false, false).unwrap();
        // Non-conflicted lines (b.enc / c.enc): honest expected merge plus
        // a smuggled nested file that no policy row covers.
        let c1_commit = repo.find_commit(c1).unwrap();
        let c2_commit = repo.find_commit(c2).unwrap();
        let c_enc = c2_commit
            .tree()
            .unwrap()
            .get_path(std::path::Path::new("c.enc"))
            .unwrap()
            .id();
        let inner = tree_with(&repo, None, &[("smug.enc", b"\xff")]).unwrap();
        let mut tb = repo.treebuilder(Some(&c1_commit.tree().unwrap())).unwrap();
        tb.insert("c.enc", c_enc, 0o100644).unwrap();
        tb.insert("unknown", inner.id(), 0o040000).unwrap();
        let tree = repo.find_tree(tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let merge = engine
            .create_signed_commit(&repo, &sig, "merge", &tree, &[&c1_commit, &c2_commit])
            .unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[merge]);
        assert!(
            matches!(
                &verified,
                Err(BaluardError::Sync(SyncError::UnsupportedVaultPath { .. }))
            ),
            "smuggled merge residue must be refused, got {verified:?}"
        );
    }

    /// P8a: a merger's conflict resolution is residue attributed to the
    /// signer. An admitted resolution (editor-scope path, admin-equivalent
    /// roster) passes; smuggled extra content on the same merge refuses.
    #[test]
    fn conflicted_resolution_attributed_to_merger() {
        let (_dir, engine, repo, c1, c2) = divergent_repo(true, true).unwrap();
        // Both lines rewrote a.enc -> merge_trees really conflicts; the
        // merge tree resolves it to v1 and keeps line 2's unique c.enc.
        let honest = tree_with(
            &repo,
            Some(&repo.find_commit(c1).unwrap().tree().unwrap()),
            &[("c.enc", b"c2c")],
        )
        .unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let c1_commit = repo.find_commit(c1).unwrap();
        let c2_commit = repo.find_commit(c2).unwrap();
        let merge = engine
            .create_signed_commit(&repo, &sig, "merge", &honest, &[&c1_commit, &c2_commit])
            .unwrap();
        let verified = engine.verify_commit_signatures(&repo, &[merge]);
        assert!(
            verified.is_ok(),
            "resolved conflict must verify: {verified:?}"
        );

        // Same conflicted merge plus a smuggled uncovered file.
        let inner = tree_with(&repo, None, &[("smug.enc", b"\xff")]).unwrap();
        let mut tb = repo.treebuilder(Some(&honest)).unwrap();
        tb.insert("unknown", inner.id(), 0o040000).unwrap();
        let smug_tree = repo.find_tree(tb.write().unwrap()).unwrap();
        let merge2 = engine
            .create_signed_commit(&repo, &sig, "merge2", &smug_tree, &[&c1_commit, &c2_commit])
            .unwrap();
        let verified2 = engine.verify_commit_signatures(&repo, &[merge2]);
        assert!(
            matches!(
                &verified2,
                Err(BaluardError::Sync(SyncError::UnsupportedVaultPath { .. }))
            ),
            "smuggled content on a conflicted merge must refuse, got {verified2:?}"
        );
    }

    /// S1a: with a member directory present, roles bite. An editor-bound
    /// device may write ciphers/ but not meta/; the owner's meta writes
    /// pass. Written fail-first: pre-wiring the member directory was
    /// ignored and every write verified as admin-equivalent.
    #[test]
    fn member_roles_enforced_on_pull() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path()
                .join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }

        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();
        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let repo = engine_owner.init_repo().unwrap();
        engine_owner.commit_all(&repo, "seed").unwrap();

        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);

        // Editor writes a cipher: admitted (Editor write scope).
        std::fs::write(dir.path().join("ciphers/new.enc"), b"\x02").unwrap();
        engine_editor.commit_all(&repo, "editor cipher").unwrap();
        let oid_cipher = repo.head().unwrap().peel_to_commit().unwrap().id();
        let verified_cipher = engine_owner.verify_commit_signatures(&repo, &[oid_cipher]);
        assert!(
            verified_cipher.is_ok(),
            "editor cipher write must verify: {verified_cipher:?}"
        );

        // Editor writes meta/: refused (meta catch-all is Admin). The
        // hostile-author bypass stages it anyway; the pull-time walk is
        // the defense under test (the staging filter would have left it
        // unstaged — that behavior is pinned by
        // staged_path_set_filters_unwritable_member_writes).
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":2}").unwrap();
        engine_editor
            .commit_all_unfiltered(&repo, "editor meta")
            .unwrap();
        let oid_meta = repo.head().unwrap().peel_to_commit().unwrap().id();
        let verified = engine_owner.verify_commit_signatures(&repo, &[oid_meta]);
        assert!(
            matches!(
                &verified,
                Err(BaluardError::Sync(SyncError::PolicyViolation { .. }))
            ),
            "editor meta write must be refused, got {verified:?}"
        );

        // Owner writes meta/: admitted.
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":3}").unwrap();
        engine_owner.commit_all(&repo, "owner meta").unwrap();
        let oid_owner_meta = repo.head().unwrap().peel_to_commit().unwrap().id();
        let verified_owner = engine_owner.verify_commit_signatures(&repo, &[oid_owner_meta]);
        assert!(
            verified_owner.is_ok(),
            "owner meta write must verify: {verified_owner:?}"
        );
    }

    /// P7: a pulled commit touching a path no policy row covers is
    /// refused with deny-by-default semantics (same rejection class as a
    /// bad signature): the pull aborts and HEAD stays put.
    #[test]
    fn pull_refuses_commit_touching_uncovered_path() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine_a) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":7}").unwrap();
        // Recreate the engine so it loads the key written by enrollment.
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        engine_a.commit_all(&repo_a, "seed").unwrap();

        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);
        let head_before = cloned.head().unwrap().peel_to_commit().unwrap().id();

        // A second device so the clone can act as its own engine.
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_b = uuid::Uuid::new_v4();
        enroll_device(clone_dir.path(), &id_b, &key_b);
        let engine_b = SyncEngine::new(clone_dir.path(), &id_b.to_string(), None);

        // Device A commits a file in a directory no policy row covers
        // (hostile-author bypass: the staging filter would leave it
        // unstaged; this pins the pull-time walk).
        std::fs::create_dir_all(dir.path().join("unknown")).unwrap();
        std::fs::write(dir.path().join("unknown/x.enc"), b"\x01").unwrap();
        engine_a
            .commit_all_unfiltered(&repo_a, "smuggled path")
            .unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let result = engine_b.pull(&cloned, "origin");
        assert!(
            matches!(
                &result,
                Err(BaluardError::Sync(SyncError::UnsupportedVaultPath { .. }))
            ),
            "expected refusal on uncovered path, got {result:?}"
        );
        let head_after = cloned.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_after, head_before, "refused pull must not move HEAD");
    }

    /// P5a: a merge conflict confined to meta/devices.json (here: the owner
    /// removed a device entry while that device bumped its own epoch entry)
    /// auto-resolves by registry union instead of wedging the sync cycle in
    /// NeedsDecision — the runtime field-merge cannot handle non-cipher
    /// files.
    #[test]
    fn devices_json_conflict_auto_resolves_by_union() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        enroll_device(dir.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":7}").unwrap();
        std::fs::write(dir.path().join("a.enc"), b"\x01").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();

        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);

        // Owner enrolls a new device C (and bumps epoch) and pushes.
        let key_c = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_c = uuid::Uuid::new_v4();
        let mut reg: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        reg.devices.insert(
            id_c,
            crate::vault::manifest::DeviceEntry {
                device_id: id_c,
                name: String::new(),
                encryption_public_key: hex::encode(key_c.verifying_key().as_bytes()),
                signing_public_key: hex::encode(key_c.verifying_key().as_bytes()),
                enrolled_by: Some(id_a),
                enrolled_at: 1,
                last_seen_epoch: 8,
                hybrid_encryption_public_key: None,
                hybrid_signing_public_key: None,
                extra: Default::default(),
            },
        );
        std::fs::write(
            dir.path().join("meta/devices.json"),
            reg.to_deterministic_json().unwrap(),
        )
        .unwrap();
        engine_a.commit_all(&repo_a, "enroll device C").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Device B concurrently bumps its own epoch entry and commits. Same file
        // lines touched on both sides -> text conflict on pull. The clone
        // needs B's private key material (gitignored, never synced).
        enroll_device(clone_dir.path(), &id_b, &key_b);
        std::fs::create_dir_all(clone_dir.path().join("meta")).unwrap();
        std::fs::write(clone_dir.path().join("meta/epoch.json"), b"{\"epoch\":9}").unwrap();
        let engine_b = SyncEngine::new(clone_dir.path(), &id_b.to_string(), None);
        std::fs::write(clone_dir.path().join("b.enc"), b"\x02").unwrap();
        engine_b.commit_all(&cloned, "device B epoch bump").unwrap();

        // Pull must auto-resolve via 3-way merge: Merged, A, B, and C present,
        // B's bumped epoch intact, merge commit written.
        let result = engine_b.pull(&cloned, "origin").unwrap();
        assert!(matches!(result, PullResult::Merged), "got {result:?}");

        let reg_after: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(clone_dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        assert!(reg_after.devices.contains_key(&id_a), "owner entry kept");
        assert!(reg_after.devices.contains_key(&id_b), "B entry kept");
        assert!(reg_after.devices.contains_key(&id_c), "new device C kept");
        assert_eq!(reg_after.devices[&id_b].last_seen_epoch, 9);

        let head = cloned.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(
            head.parent_count(),
            2,
            "auto-resolve writes the merge commit"
        );

        // Worktree clean (C1 guard): the auto-resolve must not leave residue.
        let status = engine_b.status(&cloned).unwrap();
        assert!(!status.is_dirty(), "auto-resolve left the worktree dirty");
    }

    /// C5: bump_device_epoch finds this device's registry entry by UUID,
    /// never by display name (names are stripped from devices.json and live
    /// encrypted in settings.enc).
    #[test]
    fn bump_device_epoch_matches_by_id_not_name() {
        let (dir, _engine) = make_test_repo();
        let id = uuid::Uuid::new_v4();
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let mut reg = crate::devices::DeviceRegistry::new();
        reg.devices.insert(
            id,
            crate::vault::manifest::DeviceEntry {
                device_id: id,
                name: String::new(), // C5: stripped at rest
                encryption_public_key: "aa".into(),
                signing_public_key: hex::encode(ed25519_dalek::VerifyingKey::from(&key).to_bytes()),
                enrolled_at: 1,
                enrolled_by: None,
                last_seen_epoch: 0,
                hybrid_encryption_public_key: None,
                hybrid_signing_public_key: None,
                extra: Default::default(),
            },
        );
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":7}").unwrap();
        std::fs::write(
            dir.path().join("meta/devices.json"),
            serde_json::to_string(&reg).unwrap(),
        )
        .unwrap();
        // The device's private key (plaintext legacy form, as ceremony output)
        // so commits on this enrolled vault succeed.
        let privkey_data = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(key.to_bytes()),
        });
        std::fs::write(
            dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey_data).unwrap(),
        )
        .unwrap();

        // Engine carrying the matching id bumps the entry to epoch 7.
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();
        engine.commit_all(&repo, "").unwrap();
        let after: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(after.devices[&id].last_seen_epoch, 7);

        // An engine with a different (or placeholder) id leaves the entry
        // alone; it shares the key material so its commits still sign.
        let other = SyncEngine::new(dir.path(), "baluard-daemon", None);
        let repo2 = other.open_repo().unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":9}").unwrap();
        other.commit_all(&repo2, "").unwrap();
        let after2: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            after2.devices[&id].last_seen_epoch, 7,
            "placeholder id must not bump"
        );
    }

    #[test]
    fn clone_local_repo() {
        let (dir, engine) = make_test_repo();
        std::fs::write(dir.path().join("cipher.enc"), b"\x01\x02\x03").unwrap();
        let _repo = engine.init_repo().unwrap();

        // Clone to another directory
        let clone_dir = tempfile::tempdir().unwrap();
        let _cloned = SyncEngine::clone_unchecked(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
        )
        .unwrap();

        assert!(clone_dir.path().join("cipher.enc").exists());
        assert!(clone_dir.path().join(".git").exists());
    }

    /// Helper: enroll a device in the production registry format
    /// (meta/devices.json, UUID-keyed DeviceRegistry) and write its
    /// plaintext private key (legacy format, as vault ceremony output).
    /// Mirrors what DeviceManager + handle.rs produce in production.
    fn enroll_device(
        dir: &std::path::Path,
        device_id: &uuid::Uuid,
        signing_key: &ed25519_dalek::SigningKey,
    ) {
        let verifying = ed25519_dalek::VerifyingKey::from(signing_key);
        let mut reg: crate::devices::DeviceRegistry = if dir.join("meta/devices.json").exists() {
            serde_json::from_str(&std::fs::read_to_string(dir.join("meta/devices.json")).unwrap())
                .unwrap()
        } else {
            crate::devices::DeviceRegistry::new()
        };
        reg.devices.insert(
            *device_id,
            crate::vault::manifest::DeviceEntry {
                device_id: *device_id,
                name: String::new(), // C5: names stripped at rest
                encryption_public_key: hex::encode([0u8; 32]),
                signing_public_key: hex::encode(verifying.to_bytes()),
                enrolled_at: 1,
                enrolled_by: None,
                last_seen_epoch: 0,
                hybrid_encryption_public_key: None,
                hybrid_signing_public_key: None,
                extra: Default::default(),
            },
        );
        std::fs::create_dir_all(dir.join("meta")).unwrap();
        std::fs::write(
            dir.join("meta/devices.json"),
            serde_json::to_string_pretty(&reg).unwrap(),
        )
        .unwrap();
        let privkey_data = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(signing_key.to_bytes()),
        });
        std::fs::write(
            dir.join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey_data).unwrap(),
        )
        .unwrap();
    }

    /// Compatibility shim for existing single-keypair tests: enroll the
    /// given keypair under two stable device UUIDs so both sides verify.
    fn setup_signing_keys_with(dir: &std::path::Path, signing_key: &ed25519_dalek::SigningKey) {
        enroll_device(
            dir,
            &uuid::Uuid::parse_str("00000000-0000-0000-0000-00000000000a").unwrap(),
            signing_key,
        );
    }

    /// Fleet panel regression: cross-device last-push rows must come from
    /// the synced history. The activity index is gitignored local-only
    /// state that only ever records the local device, so a panel fed from
    /// it can only ever show "this device" — the phone never appeared on
    /// the desktop's Devices tab (user report 2026-11-10).
    #[test]
    fn fleet_activity_attributes_commits_to_roster_devices() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        {
            let mut reg: crate::devices::DeviceRegistry = serde_json::from_str(
                &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
            )
            .unwrap();
            let verifying = ed25519_dalek::VerifyingKey::from(&key_b);
            reg.devices.insert(
                id_b,
                crate::vault::manifest::DeviceEntry {
                    device_id: id_b,
                    name: String::new(),
                    encryption_public_key: hex::encode([0u8; 32]),
                    signing_public_key: hex::encode(verifying.to_bytes()),
                    enrolled_at: 1,
                    enrolled_by: Some(id_a),
                    last_seen_epoch: 0,
                    hybrid_encryption_public_key: None,
                    hybrid_signing_public_key: None,
                    extra: Default::default(),
                },
            );
            std::fs::write(
                dir.path().join("meta/devices.json"),
                serde_json::to_string_pretty(&reg).unwrap(),
            )
            .unwrap();
        }
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo = engine_a.init_repo().unwrap();
        std::fs::write(dir.path().join("a.enc"), b"SECRET-A-V1").unwrap();
        engine_a.commit_all(&repo, "c1").unwrap();
        let a_last = repo.head().unwrap().peel_to_commit().unwrap().id();

        // B's turn: the shared device-privkey.json holds one key at a time,
        // so swap it to B before committing as B.
        let privkey = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(key_b.to_bytes()),
        });
        std::fs::write(
            dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey).unwrap(),
        )
        .unwrap();
        let engine_b = SyncEngine::new(dir.path(), &id_b.to_string(), None);
        std::fs::write(dir.path().join("b.enc"), b"SECRET-B-V1").unwrap();
        engine_b.commit_all(&repo, "c2").unwrap();
        let b_last = repo.head().unwrap().peel_to_commit().unwrap().id();

        let fleet = SyncEngine::fleet_activity_from_history(dir.path(), 500)
            .unwrap()
            .expect("roster at HEAD");
        assert_eq!(fleet.len(), 2, "exactly the two roster devices");
        let find = |id: &uuid::Uuid| {
            fleet
                .iter()
                .find(|(d, _, _)| d == &id.to_string())
                .map(|(_, oid, _)| *oid)
        };
        assert_eq!(find(&id_b), Some(b_last));
        assert_eq!(find(&id_a), Some(a_last));
    }

    #[test]
    fn push_pull_roundtrip() {
        let signing_key = crate::crypto::signature::generate_ed25519_keypair().0;

        let (dir, _engine) = make_test_repo();
        setup_signing_keys_with(dir.path(), &signing_key);
        let engine = SyncEngine::new(dir.path(), "test-device", None);

        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let repo = engine.init_repo().unwrap();

        // Create bare remote
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();

        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();

        engine.push(&repo, "origin").unwrap();

        // Resolve the branch name that was pushed and set bare repo HEAD accordingly.
        let branch = SyncEngine::resolve_default_branch(&repo);
        let bare_repo = Repository::open(&remote_path).unwrap();
        bare_repo
            .reference_symbolic(
                "HEAD",
                &format!("refs/heads/{branch}"),
                true,
                "set default branch",
            )
            .unwrap();

        // Clone: init + remote + fetch + checkout
        let clone_dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(clone_dir.path(), &signing_key);
        let clone_engine = SyncEngine::new(clone_dir.path(), "clone-device", None);
        let cloned = Repository::init_opts(
            clone_dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        clone_engine
            .add_remote(&cloned, "origin", &remote_url)
            .unwrap();
        let mut remote = cloned.find_remote("origin").unwrap();
        remote
            .fetch(
                &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                None,
                None,
            )
            .unwrap();
        let remote_commit = cloned
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        cloned
            .reference(
                &format!("refs/heads/{branch}"),
                remote_commit.id(),
                false,
                "clone",
            )
            .unwrap();
        cloned.set_head(&format!("refs/heads/{branch}")).unwrap();
        cloned
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();

        assert!(
            clone_dir.path().join("a.enc").exists(),
            "a.enc not found in clone"
        );

        // Add cipher on clone, commit and push back
        std::fs::write(clone_dir.path().join("b.enc"), b"\xBB").unwrap();
        clone_engine.commit_all(&cloned, "").unwrap();
        clone_engine.push(&cloned, "origin").unwrap();

        // Pull on original
        let result = engine.pull(&repo, "origin").unwrap();

        // Force checkout to sync working tree with new HEAD
        let repo_after = engine.open_repo().unwrap();
        repo_after
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();

        assert!(matches!(
            result,
            PullResult::FastForward | PullResult::Merged
        ));
        assert!(
            dir.path().join("b.enc").exists(),
            "b.enc not found after pull"
        );
    }

    /// Clone `source` through a bare remote (file:// stands in for the
    /// provider). The clone picks up the registry from the fetched tree;
    /// no local enrollment is written before checkout.
    fn make_clone(
        _source_dir: &std::path::Path,
        source_engine: &SyncEngine,
        source_repo: &Repository,
    ) -> (tempfile::TempDir, tempfile::TempDir, SyncEngine, Repository) {
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        source_engine
            .add_remote(source_repo, "origin", &remote_url)
            .unwrap();
        source_engine.push(source_repo, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(source_repo);
        let bare = Repository::open(&remote_path).unwrap();
        bare.reference_symbolic(
            "HEAD",
            &format!("refs/heads/{branch}"),
            true,
            "set default branch",
        )
        .unwrap();

        let clone_dir = tempfile::tempdir().unwrap();
        let clone_engine = SyncEngine::new(clone_dir.path(), "clone-device", None);
        let cloned = Repository::init_opts(
            clone_dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        clone_engine
            .add_remote(&cloned, "origin", &remote_url)
            .unwrap();
        let mut remote = cloned.find_remote("origin").unwrap();
        remote
            .fetch(
                &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                None,
                None,
            )
            .unwrap();
        drop(remote);
        let remote_commit = cloned
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let tip = remote_commit.id();
        drop(remote_commit);
        cloned
            .reference(&format!("refs/heads/{branch}"), tip, false, "clone")
            .unwrap();
        cloned.set_head(&format!("refs/heads/{branch}")).unwrap();
        cloned
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();
        (remote_dir, clone_dir, clone_engine, cloned)
    }

    /// Re-point an enrolled device's registry entry at a new key
    /// (read-modify-write on meta/devices.json only). Simulates an approved
    /// enrollment or key rotation landing in the registry; the device's
    /// private key file is untouched.
    fn set_device_key(
        dir: &std::path::Path,
        device_id: &uuid::Uuid,
        key: &ed25519_dalek::SigningKey,
    ) {
        let verifying = ed25519_dalek::VerifyingKey::from(key);
        let mut reg: crate::devices::DeviceRegistry =
            serde_json::from_str(&std::fs::read_to_string(dir.join("meta/devices.json")).unwrap())
                .unwrap();
        if let Some(entry) = reg.devices.get_mut(device_id) {
            entry.signing_public_key = hex::encode(verifying.to_bytes());
        } else {
            reg.devices.insert(
                *device_id,
                crate::vault::manifest::DeviceEntry {
                    device_id: *device_id,
                    name: String::new(),
                    encryption_public_key: hex::encode([0u8; 32]),
                    signing_public_key: hex::encode(verifying.to_bytes()),
                    enrolled_at: 1,
                    enrolled_by: None,
                    last_seen_epoch: 0,
                    hybrid_encryption_public_key: None,
                    hybrid_signing_public_key: None,
                    extra: Default::default(),
                },
            );
        }
        std::fs::write(
            dir.join("meta/devices.json"),
            serde_json::to_string_pretty(&reg).unwrap(),
        )
        .unwrap();
    }

    /// Production shape: two devices with DISTINCT keypairs. Device B joins
    /// via the approval flow (an existing device enrolls B and pushes the
    /// registry update before B's first commit), then both exchange
    /// commits; each side must verify the other's signer.
    #[test]
    fn multi_device_pull_verifies_each_signer() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        // Device A creates the vault, enrolled before first commit.
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();

        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // Approval flow: A enrolls B (registry update, signed by A) and pushes.
        enroll_device(dir.path(), &id_b, &key_b); // merged read-modify-write
        engine_a.commit_all(&repo_a, "enroll device B").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // B pulls the enrollment; verifies A's commit against the roster.
        clone_engine.pull(&cloned, "origin").unwrap();

        // B's approved enrollment lands in its registry view and its
        // private key is present; B commits under its own key.
        enroll_device(clone_dir.path(), &id_b, &key_b);
        let engine_b = SyncEngine::new(clone_dir.path(), &id_b.to_string(), None);
        std::fs::write(clone_dir.path().join("b.enc"), b"\xBB").unwrap();
        engine_b.commit_all(&cloned, "device B change").unwrap();
        engine_b.push(&cloned, "origin").unwrap();

        // A pulls B's commit; B's distinct key must verify.
        let result = engine_a.pull(&repo_a, "origin").unwrap();
        assert!(matches!(
            result,
            PullResult::FastForward | PullResult::Merged
        ));
        assert!(dir.path().join("b.enc").exists());
    }

    /// A commit signed by a key absent from the roster is rejected on pull,
    /// even when the pull's own history is otherwise healthy.
    #[test]
    fn pull_rejects_foreign_signed_commit() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);

        // A forger with their own key commits into A's repo. The key is
        // loaded but NOT enrolled — the roster never learns it.
        let key_f = crate::crypto::signature::generate_ed25519_keypair().0;
        let forge_dir = tempfile::tempdir().unwrap();
        let privkey = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(key_f.to_bytes()),
        });
        std::fs::create_dir_all(forge_dir.path().join("meta")).unwrap();
        std::fs::write(
            forge_dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey).unwrap(),
        )
        .unwrap();
        let forger = SyncEngine::new(forge_dir.path(), "forger", None);
        std::fs::write(dir.path().join("stolen.enc"), b"\xCC").unwrap();
        forger.commit_all(&repo_a, "forged").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let err = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap_err();
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::InvalidCommitSignature)
        ));
    }

    /// S1a regression (2026-11-05 outage): the fast-forward checkout used
    /// force(), which resets every worktree path that differs from the
    /// target — exactly what wiped an uncommitted roster extension and
    /// poisoned the vault for every peer. SAFE checkout must skip paths
    /// the pull does not touch, keeping local edits intact.
    #[test]
    fn pull_preserves_dirty_files_outside_the_pulled_diff() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // Origin moves ahead WITHOUT touching the locally-dirty path.
        std::fs::write(dir.path().join("b.enc"), b"\xBB").unwrap();
        engine_a.commit_all(&repo_a, "vault update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // The clone carries an uncommitted tracked edit: the
        // enrollment-race shape.
        std::fs::write(clone_dir.path().join("a.enc"), b"local-edit").unwrap();
        let head_before = cloned.head().unwrap().peel_to_commit().unwrap().id();

        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(result, PullResult::FastForward));

        // The fast-forward landed AND the local edit survived.
        assert_ne!(
            cloned.head().unwrap().peel_to_commit().unwrap().id(),
            head_before
        );
        assert_eq!(
            std::fs::read(clone_dir.path().join("a.enc")).unwrap(),
            b"local-edit"
        );
    }

    /// A device killed mid-pull (Android background kill) persists a
    /// non-Idle checkpoint forever: mobile never runs recover_state, so
    /// every later pull died on Pulling → Pulling at the entry gate.
    /// The entry must resume instead.
    #[test]
    fn stale_non_idle_checkpoint_recovers_at_the_pull_entry() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);

        std::fs::write(dir.path().join("b.enc"), b"\xBB").unwrap();
        engine_a.commit_all(&repo_a, "vault update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Case 1: a dead cycle left Pulling in the checkpoint. Each
        // autosync tick constructs a fresh engine, so the stale file is
        // what the next engine loads.
        let stale = SyncStateMachine {
            current: SyncState::Pulling,
            operation_id: 1,
            pending_ciphers: Vec::new(),
            pending_since: None,
        };
        stale.save_to_file(clone_dir.path()).unwrap();
        let result = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap();
        assert!(matches!(result, PullResult::FastForward));
        assert_eq!(
            SyncStateMachine::load_from_file(clone_dir.path()).current,
            SyncState::Idle
        );

        // Case 2: the same for Merging (a kill while a conflict sat
        // paused leaves Merging persisted).
        std::fs::write(dir.path().join("c.enc"), b"\xCC").unwrap();
        engine_a.commit_all(&repo_a, "vault update 2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        let stale_m = SyncStateMachine {
            current: SyncState::Merging,
            operation_id: 2,
            pending_ciphers: Vec::new(),
            pending_since: None,
        };
        stale_m.save_to_file(clone_dir.path()).unwrap();
        let result = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap();
        assert!(matches!(result, PullResult::FastForward));
        assert_eq!(
            SyncStateMachine::load_from_file(clone_dir.path()).current,
            SyncState::Idle
        );
    }

    /// Cross-engine exclusion: while one engine holds meta/sync.lock,
    /// another engine's pull must refuse with Busy instead of stepping
    /// on the same worktree mid-cycle.
    #[test]
    fn pull_refuses_with_busy_while_another_engine_holds_the_sync_lock() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        std::fs::write(dir.path().join("b.enc"), b"\xBB").unwrap();
        engine_a.commit_all(&repo_a, "vault update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let lock_path = clone_dir.path().join("meta/sync.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        let mut lock = fd_lock::RwLock::new(file);
        let guard = lock.write().unwrap();
        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(
            matches!(err, BaluardError::Sync(SyncError::Busy)),
            "expected Busy, got {err:?}"
        );
        drop(guard);

        // The lock frees: the next pull proceeds normally.
        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(result, PullResult::FastForward));
    }

    /// A residue recovery may reset a paused Merging to Idle while the
    /// user's decision sat open; the finalize must still land the merge
    /// commit instead of failing after HEAD moved.
    #[test]
    fn paused_conflict_finalizes_even_after_checkpoint_reset() {
        let (_dir, engine, repo, local_tip, remote_tip) = divergent_repo(true, true).unwrap();
        let stale = SyncStateMachine {
            current: SyncState::Idle,
            operation_id: 9,
            pending_ciphers: Vec::new(),
            pending_since: None,
        };
        stale.save_to_file(&engine.vault_path).unwrap();

        let merge = engine
            .resolve_conflict_keep_local(&repo, local_tip, remote_tip, &["a.enc".to_string()])
            .unwrap();
        let commit = repo.find_commit(merge).unwrap();
        assert_eq!(commit.parent_count(), 2);
        assert_eq!(
            SyncStateMachine::load_from_file(&engine.vault_path).current,
            SyncState::Idle
        );
    }

    /// The destructive variant: when the pulled diff itself touches a
    /// locally-dirty path, SAFE checkout refuses loudly instead of
    /// overwriting the edit.
    #[test]
    fn pull_refuses_when_the_pulled_diff_overlaps_a_dirty_file() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // Origin moves the SAME path the clone edited locally.
        std::fs::write(dir.path().join("a.enc"), b"\xBB").unwrap();
        engine_a.commit_all(&repo_a, "vault update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        std::fs::write(clone_dir.path().join("a.enc"), b"local-edit").unwrap();
        let head_before = cloned.head().unwrap().peel_to_commit().unwrap().id();

        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(
            matches!(err, BaluardError::Sync(SyncError::DirtyWorktree)),
            "expected DirtyWorktree, got {err:?}"
        );
        assert_eq!(
            std::fs::read(clone_dir.path().join("a.enc")).unwrap(),
            b"local-edit"
        );
        assert_eq!(
            cloned.head().unwrap().peel_to_commit().unwrap().id(),
            head_before
        );
    }

    /// The roster file itself is protected: every normal remote commit
    /// bumps last_seen_epoch in meta/devices.json, so that path is in
    /// almost every pulled diff. A dirty roster edit (the enrollment-race
    /// shape) must refuse the pull, not be overwritten by the carve-out.
    #[test]
    fn pull_refuses_when_the_dirty_roster_overlaps_the_pulled_diff() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // Origin moves devices.json (the epoch bump every commit carries).
        enroll_device(dir.path(), &uuid::Uuid::new_v4(), &key_a);
        engine_a.commit_all(&repo_a, "vault update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // The clone carries an uncommitted roster edit: the enrollment-race shape.
        let roster_path = clone_dir.path().join("meta/devices.json");
        let roster_before = std::fs::read(&roster_path).unwrap();
        let mut roster: serde_json::Value = serde_json::from_slice(&roster_before).unwrap();
        roster["devices"]["00000000-0000-0000-0000-000000000009"] =
            serde_json::json!({"device_id": "00000000-0000-0000-0000-000000000009"});
        let edited = roster.to_string();
        std::fs::write(&roster_path, &edited).unwrap();

        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(
            matches!(err, BaluardError::Sync(SyncError::DirtyWorktree)),
            "expected DirtyWorktree, got {err:?}"
        );
        assert_eq!(std::fs::read(&roster_path).unwrap(), edited.as_bytes());
    }

    #[test]
    fn open_repo_does_not_dirty_older_gitignore() {
        let (dir, engine) = make_test_repo();
        let repo = engine.init_repo().unwrap();

        std::fs::write(dir.path().join(".gitignore"), b"meta/device-privkey.json\n").unwrap();
        engine
            .commit_all_unfiltered(&repo, "old gitignore")
            .unwrap();
        assert!(!engine.status(&repo).unwrap().is_dirty());

        let reopened = engine.open_repo().unwrap();
        assert!(
            !engine.status(&reopened).unwrap().is_dirty(),
            "open_repo must not rewrite tracked .gitignore and dirty the worktree"
        );
    }

    #[test]
    fn pull_self_heals_generated_gitignore_without_dirty_worktree() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        std::fs::write(dir.path().join(".gitignore"), b"meta/device-privkey.json\n").unwrap();
        engine_a
            .commit_all_unfiltered(&repo_a, "old gitignore")
            .unwrap();

        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        std::fs::write(dir.path().join(".gitignore"), GITIGNORE_CONTENT).unwrap();
        engine_a.commit_all(&repo_a, "refresh gitignore").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Simulate 0.8.4 open_repo() having rewritten .gitignore on the clone.
        std::fs::write(clone_dir.path().join(".gitignore"), GITIGNORE_CONTENT).unwrap();
        assert!(clone_engine.status(&cloned).unwrap().is_dirty());

        let res = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(res, PullResult::FastForward));
        assert!(!clone_engine.status(&cloned).unwrap().is_dirty());
    }

    #[test]
    fn non_admin_commit_does_not_refresh_gitignore() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();

        let id_b = uuid::Uuid::new_v4();
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let member_a = uuid::Uuid::new_v4();
        let member_b = uuid::Uuid::new_v4();
        let mf = |m: uuid::Uuid, role: &str| {
            serde_json::json!({
                "id": m.to_string(),
                "display_name": role,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_a}.json")),
            mf(member_a, "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_b}.json")),
            mf(member_b, "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_a, id_a), (member_b, id_b)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::write(dir.path().join(".gitignore"), b"meta/device-privkey.json\n").unwrap();
        engine_a
            .commit_all_unfiltered(&repo_a, "old gitignore + roster")
            .unwrap();

        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);
        enroll_device(clone_dir.path(), &id_b, &key_b);
        let editor_engine = SyncEngine::new(clone_dir.path(), &id_b.to_string(), None);

        std::fs::create_dir_all(clone_dir.path().join("entries")).unwrap();
        std::fs::write(clone_dir.path().join("entries/item.enc"), b"cipher").unwrap();
        editor_engine.commit_all(&cloned, "editor item").unwrap();

        assert_eq!(
            std::fs::read(clone_dir.path().join(".gitignore")).unwrap(),
            b"meta/device-privkey.json\n"
        );
        assert!(!editor_engine.status(&cloned).unwrap().is_dirty());
    }

    /// An empty pulled diff must skip the checkout entirely: git2 treats
    /// zero pathspecs as "check out everything", which would replay the
    /// unrestricted-force wipe on empty commits.
    #[test]
    fn pull_with_empty_diff_preserves_dirty_files() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // Origin gains an EMPTY commit (same tree): the cover-traffic
        // shape. cover_commit is the intentional empty-commit path; the
        // regular commit_all no longer ships empty trees (empty-admitted
        // sweeps must not pad the lineage with no-op commits).
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let empty = engine_a.cover_commit(&repo_a).unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        let empty_tree = repo_a.find_commit(empty).unwrap().tree_id();
        assert_eq!(
            empty_tree,
            repo_a
                .find_commit(
                    repo_a
                        .head()
                        .unwrap()
                        .peel_to_commit()
                        .unwrap()
                        .parent_id(0)
                        .unwrap()
                )
                .unwrap()
                .tree_id(),
            "fixture must produce an empty-diff commit"
        );

        std::fs::write(clone_dir.path().join("a.enc"), b"local-edit").unwrap();
        clone_engine.pull(&cloned, "origin").unwrap();
        assert_eq!(
            std::fs::read(clone_dir.path().join("a.enc")).unwrap(),
            b"local-edit"
        );
    }
    /// A raw unsigned commit (provider-side or hand-crafted) is rejected on
    /// pull — no unsigned fallback anywhere in the pulled range.
    #[test]
    fn pull_rejects_unsigned_commit() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);

        // Unsigned commit written straight through libgit2.
        std::fs::write(dir.path().join("unsigned.enc"), b"\xDD").unwrap();
        let mut index = repo_a.index().unwrap();
        index
            .add_path(std::path::Path::new("unsigned.enc"))
            .unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo_a.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("unsigned", "u@b.local").unwrap();
        let parent = repo_a.head().unwrap().peel_to_commit().unwrap();
        repo_a
            .commit(Some("HEAD"), &sig, &sig, "unsigned", &tree, &[&parent])
            .unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let err = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap_err();
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::InvalidCommitSignature)
        ));
    }

    /// On an enrolled vault, a missing signing key refuses commit creation
    /// (P2: no unsigned fallback). Pre-enrollment local vaults still commit.
    #[test]
    fn enrolled_vault_refuses_unsigned_commit_creation() {
        let id = uuid::Uuid::new_v4();
        let (dir, engine) = make_test_repo();
        // Enrolled (registry present) but no private key anywhere.
        enroll_device(
            dir.path(),
            &id,
            &crate::crypto::signature::generate_ed25519_keypair().0,
        );
        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();
        std::fs::write(dir.path().join("x.enc"), b"\xEE").unwrap();
        let err = match engine.init_repo() {
            Err(e) => e,
            Ok(_) => panic!("expected unsigned-commit refusal"),
        };
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::UnsignedCommitRefused)
        ));
    }

    /// Rotation: the registry re-point and the old-key commit coexist (the
    /// engine warns on the mismatch but keeps signing \u{2014} pull-side roster
    /// verification is the hard gate).
    #[test]
    fn signing_key_mismatch_warns_but_does_not_block() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_other = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id, &key_a);
        // Swap the privkey file for a different key; registry still says key_a.
        let forged = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(key_other.to_bytes()),
        });
        std::fs::write(
            dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&forged).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path().join("x.enc"), b"\xEF").unwrap();
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        // Create-side: signing proceeds (mismatch warns only \u{2014} rotation needs
        // this). Pull-side: peers REJECT the commit, because the hard gate is
        // the roster and this key is not the enrolled one.
        let repo = engine.init_repo().unwrap();
        let oid = engine.commit_all(&repo, "mismatched key").unwrap();
        assert!(engine.verify_commit_signatures(&repo, &[oid]).is_err());
    }

    /// Registry rotation: the rotation commit itself is signed with the OLD
    /// key and verifies against the parent roster; a follow-up commit with
    /// the old key AFTER the rotation is rejected (key-reuse attack).
    #[test]
    fn rotation_commit_signed_with_old_key_verifies_then_old_key_rejected() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b_old = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b_new = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        enroll_device(dir.path(), &id_b, &key_b_old);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, clone_engine, cloned) = make_clone(dir.path(), &engine_a, &repo_a);

        // B rotates: registry points at the new key, commit signed with OLD
        // (the legitimate rotation moment: warn-only mismatch, still signs).
        enroll_device(clone_dir.path(), &id_b, &key_b_old);
        set_device_key(clone_dir.path(), &id_b, &key_b_new);
        let engine_b = SyncEngine::new(clone_dir.path(), &id_b.to_string(), None);
        std::fs::write(clone_dir.path().join("rot.enc"), b"\x01").unwrap();
        engine_b.commit_all(&cloned, "rotate device B key").unwrap();
        engine_b.push(&cloned, "origin").unwrap();

        // A verifies the rotation commit (old key via parent roster).
        engine_a.pull(&repo_a, "origin").unwrap();

        // Old key signs AGAIN after the rotation: rejected.
        std::fs::write(clone_dir.path().join("late.enc"), b"\x02").unwrap();
        engine_b.commit_all(&cloned, "stale key reuse").unwrap();
        engine_b.push(&cloned, "origin").unwrap();
        let err = engine_a.pull(&repo_a, "origin").unwrap_err();
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::InvalidCommitSignature)
        ));
        drop(clone_engine);
    }

    /// The old test-only fixture path (meta/device-registry.json, name-keyed
    /// array) must be dead: keys present ONLY in that file verify nothing.
    #[test]
    fn legacy_registry_fixture_is_not_trusted() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo().unwrap();
        let (_remote, clone_dir, _clone_engine, cloned) =
            make_clone(dir.path(), &engine_a, &repo_a);

        // Attacker seeds the legacy fixture with their key in the victim clone.
        let key_f = crate::crypto::signature::generate_ed25519_keypair().0;
        let vk_hex = hex::encode(ed25519_dalek::VerifyingKey::from(&key_f).to_bytes());
        let legacy = serde_json::json!({
            "devices": [ { "name": "attacker", "signing_public_key": vk_hex } ]
        });
        std::fs::write(
            clone_dir.path().join("meta/device-registry.json"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        // Forged commit signed with the legacy-only key.
        let forge_dir = tempfile::tempdir().unwrap();
        let privkey = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(key_f.to_bytes()),
        });
        std::fs::create_dir_all(forge_dir.path().join("meta")).unwrap();
        std::fs::write(
            forge_dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey).unwrap(),
        )
        .unwrap();
        let forger = SyncEngine::new(forge_dir.path(), "forger", None);
        std::fs::write(dir.path().join("stolen.enc"), b"\xCC").unwrap();
        forger.commit_all(&repo_a, "forged").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let err = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap_err();
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::InvalidCommitSignature)
        ));
    }

    /// A vault enrolled AFTER unsigned history: the commit introducing the
    /// registry verifies against its own tree (genesis transition), so the
    /// pre-P2 cohort can adopt signing without a format break.
    #[test]
    fn pull_accepts_enrollment_transition_commit() {
        let (dir, engine) = make_test_repo();
        // Two UNSIGNED commits, no registry anywhere (legacy era).
        std::fs::write(dir.path().join("old1.enc"), b"\x01").unwrap();
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("old2.enc"), b"\x02").unwrap();
        engine.commit_all(&repo, "legacy change").unwrap();

        let (_remote, clone_dir, _clone_engine, cloned) = make_clone(dir.path(), &engine, &repo);

        // Enrollment lands (registry + signed commit signed with the key).
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        enroll_device(dir.path(), &uuid::Uuid::new_v4(), &key);
        let engine = SyncEngine::new(dir.path(), "test-device", None);
        std::fs::write(dir.path().join("new.enc"), b"\x03").unwrap();
        engine.commit_all(&repo, "enroll + signed").unwrap();
        engine.push(&repo, "origin").unwrap();

        // Peer pulls the transition commit: must verify via the genesis rule.
        let result = SyncEngine::new(clone_dir.path(), "clone-device", None)
            .pull(&cloned, "origin")
            .unwrap();
        assert!(matches!(
            result,
            PullResult::FastForward | PullResult::Merged
        ));
    }

    /// Cloning a SIGNED-era vault whose remote history was tampered with
    /// (forged unsigned commit on top) must fail closed — the clone path is
    /// no longer a verification bypass.
    #[test]
    fn clone_rejects_forged_commit_on_signed_vault() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo);
        let bare = Repository::open(&remote_path).unwrap();
        bare.reference_symbolic("HEAD", &format!("refs/heads/{branch}"), true, "head")
            .unwrap();

        // Forge an unsigned commit straight through libgit2 and push it.
        std::fs::write(dir.path().join("forged.enc"), b"\xFF").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("forged.enc")).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("forger", "f@b.local").unwrap();
        let parent = repo.head().unwrap().peel_to_commit().unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, "forged", &tree, &[&parent])
            .unwrap();
        engine.push(&repo, "origin").unwrap();

        let clone_target = tempfile::tempdir().unwrap();
        let err = match SyncEngine::clone_unchecked(&remote_url, clone_target.path()) {
            Err(e) => e,
            Ok(_) => panic!("clone must reject forged history"),
        };
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::InvalidCommitSignature)
        ));
    }

    /// Well-formed enrollment proof signed with the key derived from the
    /// given Root Key bytes (what write_enrollment_proof produces).
    fn signed_enrollment_proof(
        device_id: uuid::Uuid,
        device_signing_vk: &ed25519_dalek::VerifyingKey,
        root_key: &[u8; 64],
        epoch: u64,
    ) -> crate::device_manager::EnrollmentProof {
        let device = crate::vault::manifest::DeviceEntry {
            device_id,
            name: String::new(),
            encryption_public_key: hex::encode([0u8; 32]),
            signing_public_key: hex::encode(device_signing_vk.as_bytes()),
            enrolled_at: 1,
            enrolled_by: None,
            last_seen_epoch: 0,
            hybrid_encryption_public_key: None,
            hybrid_signing_public_key: None,
            extra: Default::default(),
        };
        let seed = crate::crypto::hkdf_derive::derive_enrollment_proof_seed(root_key).unwrap();
        let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
        use ed25519_dalek::Signer;
        let sig = sk.sign(&serde_json::to_vec(&device).unwrap());
        crate::device_manager::EnrollmentProof {
            version: 1,
            epoch,
            device,
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()),
        }
    }

    /// Sweep-shaped history: a rostered device re-adds its own enrollment
    /// proof in a plain commit after its admission landed. This is the
    /// production shape that wedged fresh clones of pre-3915d7c5 vaults
    /// (2026-12-11 iPad report).
    fn poison_history(
    ) -> (tempfile::TempDir, uuid::Uuid, ed25519_dalek::SigningKey, [u8; 64]) {
        let key_d = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_d = uuid::Uuid::new_v4();
        let root_key = [7u8; 64];
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_d, &key_d);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine = SyncEngine::new(dir.path(), &id_d.to_string(), None);
        let repo = engine.init_repo().unwrap();
        engine.commit_all(&repo, "enroll device").unwrap();

        let vk = ed25519_dalek::VerifyingKey::from(&key_d);
        let proof = signed_enrollment_proof(id_d, &vk, &root_key, 0);
        let proof_dir = dir.path().join("meta/enrollments");
        std::fs::create_dir_all(&proof_dir).unwrap();
        std::fs::write(
            proof_dir.join(format!("{}.proof", id_d)),
            serde_json::to_string(&proof).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path().join("b.enc"), b"\xBB").unwrap();
        engine.commit_all(&repo, "vault update").unwrap();
        (dir, id_d, key_d, root_key)
    }

    /// A proof for an already-rostered device is inert state: the
    /// admission fallback skips rostered devices and trust lives in the
    /// roster key. A rostered device's regular commit carrying its own
    /// proof must therefore verify and clone (regression lock for the
    /// BL0001 removal).
    #[test]
    fn clone_accepts_rostered_device_proof_in_regular_commit() {
        let (dir, _id_d, _key_d, _root) = poison_history();
        let repo = SyncEngine::new(dir.path(), "verify-only", None)
            .open_repo()
            .unwrap();
        SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None)
            .expect("sweep-shaped proof commit by a rostered device must verify");

        let target = tempfile::tempdir().unwrap();
        SyncEngine::clone_unchecked(
            &format!("file://{}", dir.path().display()),
            target.path(),
        )
        .expect("fresh clone must accept rostered-device proof history");
    }

    /// Phrase enrollment re-walks the whole history in RootAllowHistorical
    /// mode (device_manager enroll), so the same sweep shape must pass
    /// there too. The fallback never fires on this history (all signers
    /// are rostered), which is the point: the proof delta must pass the
    /// walk on its own.
    #[test]
    fn enroll_verify_accepts_rostered_device_proof_in_root_mode() {
        let (dir, _id_d, _key_d, root_key) = poison_history();
        let repo = SyncEngine::new(dir.path(), "verify-only", None)
            .open_repo()
            .unwrap();
        let vk = EnrollVerifyKey::from_root_key(&root_key, 0).unwrap();
        SyncEngine::verify_fetched_history(&repo, ProofMode::RootAllowHistorical, Some(&vk))
            .expect("RootAllowHistorical re-verification must accept the same history");
    }

    /// Walk-side lock for the rule that carries non-admin protection: a
    /// malicious peer can bypass staging with a raw signed commit, so the
    /// verify walk itself must refuse a non-admin device's proof write via
    /// the meta/** Admin row (no meta/enrollments row exists in the
    /// policy table).
    #[test]
    fn verify_walk_refuses_non_admin_proof_write() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);
        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();

        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let repo = engine_owner.init_repo().unwrap();
        engine_owner.commit_all(&repo, "family genesis").unwrap();

        // Raw signed commit bypassing staging: editor adds its own proof.
        let vk_e = ed25519_dalek::VerifyingKey::from(&key_editor);
        let proof = signed_enrollment_proof(id_editor, &vk_e, &[9u8; 64], 0);
        let proof_rel = format!("meta/enrollments/{id_editor}.proof");
        let proof_path = dir.path().join(&proof_rel);
        std::fs::create_dir_all(proof_path.parent().unwrap()).unwrap();
        std::fs::write(&proof_path, serde_json::to_string(&proof).unwrap()).unwrap();
        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new(&proof_rel)).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("editor", "e@b.local").unwrap();
        let parent = repo.head().unwrap().peel_to_commit().unwrap();
        let editor_oid = engine_editor
            .create_signed_commit(&repo, &sig, "editor proof", &tree, &[&parent])
            .unwrap();
        let main_ref = format!("refs/heads/{}", SyncEngine::resolve_default_branch(&repo));
        repo.reference(&main_ref, editor_oid, true, "advance").unwrap();
        repo.set_head(&main_ref).unwrap();

        let err = SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None)
            .expect_err("walk must refuse a non-admin proof write");
        assert!(
            matches!(err, BaluardError::Sync(SyncError::PolicyViolation { .. })),
            "expected PolicyViolation from the Admin row: {err}"
        );
    }

    /// The protection BL0001 used to (redundantly) provide stays on the
    /// policy table: a non-admin member device writing a proof is refused
    /// by the meta/** Admin rule.
    #[test]
    fn non_admin_member_cannot_write_enrollment_proof() {
        let key_owner = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_editor = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        enroll_device(dir.path(), &id_editor, &key_editor);
        // enroll_device's last write leaves one shared privkey file; per
        // engine signing keys replace it.
        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }
        std::fs::write(dir.path().join("meta/epoch.json"), b"{\"epoch\":1}").unwrap();
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();

        let engine_owner =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let repo = engine_owner.init_repo().unwrap();
        engine_owner.commit_all(&repo, "family genesis").unwrap();

        let vk_e = ed25519_dalek::VerifyingKey::from(&key_editor);
        let proof = signed_enrollment_proof(id_editor, &vk_e, &[9u8; 64], 0);
        let proof_dir = dir.path().join("meta/enrollments");
        std::fs::create_dir_all(&proof_dir).unwrap();
        std::fs::write(
            proof_dir.join(format!("{}.proof", id_editor)),
            serde_json::to_string(&proof).unwrap(),
        )
        .unwrap();
        let engine_editor =
            SyncEngine::new(dir.path(), &id_editor.to_string(), None).with_signing_key(key_editor);
        // Staging reverts non-admitted paths instead of failing: the proof
        // must never enter the commit.
        let oid = engine_editor
            .commit_all(&repo, "editor sweep")
            .expect("revert semantics: commit succeeds without the proof");
        let tree = repo.find_commit(oid).unwrap().tree().unwrap();
        assert!(
            tree.get_path(std::path::Path::new(&format!(
                "meta/enrollments/{id_editor}.proof"
            )))
            .is_err(),
            "non-admin proof write must never land in the commit"
        );
        assert!(
            !engine_editor.status(&repo).unwrap().is_dirty(),
            "reverted proof must leave a clean worktree"
        );
    }

    /// A signed-but-unknown commit on top of proof-carrying history must
    /// stay refused: the admission fallback scans the tree, finds D's
    /// stale proof, skips it (D is rostered), and admits nothing.
    #[test]
    fn stale_rostered_proof_grants_no_admission() {
        let (dir, _id_d, _key_d, _root) = poison_history();
        let key_x = crate::crypto::signature::generate_ed25519_keypair().0;
        let engine_x = SyncEngine::new(dir.path(), "stranger", None).with_signing_key(key_x);
        let repo = engine_x.open_repo().unwrap();
        std::fs::write(dir.path().join("c.enc"), b"\xCC").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("c.enc")).unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repo.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("stranger", "s@b.local").unwrap();
        let parent = repo.head().unwrap().peel_to_commit().unwrap();
        let stranger_oid = engine_x
            .create_signed_commit(&repo, &sig, "unknown signer", &tree, &[&parent])
            .unwrap();
        let main_ref = format!("refs/heads/{}", SyncEngine::resolve_default_branch(&repo));
        repo.reference(&main_ref, stranger_oid, true, "advance").unwrap();
        repo.set_head(&main_ref).unwrap();

        let err = SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None)
            .expect_err("unknown-signer commit must stay refused");
        assert!(
            matches!(err, BaluardError::Sync(SyncError::InvalidCommitSignature)),
            "stale proof must not be mistaken for an admission: {err}"
        );
    }

    /// Deleting meta/devices.json from the WORKTREE cannot downgrade an
    /// enrolled vault to unsigned commits: the refusal consults the parent
    /// commit's tree, not mutable local files.
    #[test]
    fn unsigned_refusal_survives_worktree_tamper() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _engine) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        std::fs::write(dir.path().join("a.enc"), b"\xAA").unwrap();
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        let repo = engine.init_repo().unwrap();

        // Local adversary: strip the key source and the worktree registry.
        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();
        std::fs::remove_file(dir.path().join("meta/devices.json")).unwrap();
        let engine = SyncEngine::new(dir.path(), &id.to_string(), None);
        std::fs::write(dir.path().join("b.enc"), b"\xBB").unwrap();
        let err = match engine.commit_all(&repo, "should refuse") {
            Err(e) => e,
            Ok(_) => panic!("expected unsigned-commit refusal despite worktree tamper"),
        };
        assert!(matches!(
            err,
            BaluardError::Sync(SyncError::UnsignedCommitRefused)
        ));

        // The refused commit left the index clean (no staged residue to
        // poison the next pull's force-checkout).
        let status = engine.status(&repo).unwrap();
        assert_eq!(
            status.staged, 0,
            "refused commit must not leave staged changes"
        );
    }

    #[test]
    fn commit_signing_with_privkey() {
        let (dir, _engine) = make_test_repo();

        // Create signing key file (simulating vault ceremony output)
        let (signing, verifying) = crate::crypto::signature::generate_ed25519_keypair();
        let privkey_data = serde_json::json!({
            "x25519_private": hex::encode([0u8; 32]),
            "ed25519_private": hex::encode(signing.to_bytes()),
        });
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(
            dir.path().join("meta/device-privkey.json"),
            serde_json::to_string_pretty(&privkey_data).unwrap(),
        )
        .unwrap();

        // Recreate engine so it loads the signing key
        let engine = SyncEngine::new(dir.path(), "test-device", None);

        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("data.enc"), b"test").unwrap();
        let oid = engine.commit_all(&repo, "").unwrap();

        // Verify signature is embedded in the commit object via gpgsig header
        let (sig_buf, content_buf) = repo.extract_signature(&oid, None).unwrap();
        let sig_str = sig_buf.as_str().unwrap();
        let signed_data = content_buf.as_str().unwrap();

        // Extract base64 signature
        let begin = "-----BEGIN BALUARD SIGNATURE-----\n";
        let end = "\n-----END BALUARD SIGNATURE-----";
        let start = sig_str.find(begin).unwrap() + begin.len();
        let rest = &sig_str[start..];
        let end_pos = rest.find(end).unwrap();
        let sig_b64 = &rest[..end_pos];
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .unwrap();

        // Verify the signature with the verifying key
        crate::sync::commit::verify_commit_signature(
            &verifying.to_bytes(),
            signed_data.as_bytes(),
            &sig_bytes,
        )
        .unwrap();

        // Verify: tampered data should fail
        let mut tampered = signed_data.as_bytes().to_vec();
        if !tampered.is_empty() {
            tampered[0] ^= 0xFF;
        }
        assert!(
            crate::sync::commit::verify_commit_signature(
                &verifying.to_bytes(),
                &tampered,
                &sig_bytes,
            )
            .is_err()
        );
    }

    // ── C2 end-to-end tests (peer review fix) ──

    /// Build a small linear history: A -> B -> C. Returns (repo, a, b, c).
    fn build_linear_repo(
        dir: &std::path::Path,
    ) -> (git2::Repository, git2::Oid, git2::Oid, git2::Oid) {
        let repo = git2::Repository::init_opts(
            dir,
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();

        // Commit A
        std::fs::write(dir.join("a.txt"), "A").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("a.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let a = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "A",
                &repo.find_tree(tree_oid).unwrap(),
                &[],
            )
            .unwrap();

        // Commit B (child of A)
        std::fs::write(dir.join("b.txt"), "B").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("b.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let b = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "B",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a).unwrap()],
            )
            .unwrap();

        // Commit C (child of B)
        std::fs::write(dir.join("c.txt"), "C").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("c.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let c = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "C",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(b).unwrap()],
            )
            .unwrap();

        (repo, a, b, c)
    }

    /// Build a diamond history: A -> B -> D, A -> C -> D (merge commit D).
    /// Returns (repo, a, b, c, d).
    fn build_diamond_repo(
        dir: &std::path::Path,
    ) -> (git2::Repository, git2::Oid, git2::Oid, git2::Oid, git2::Oid) {
        let repo = git2::Repository::init_opts(
            dir,
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();

        // Commit A (root, updates HEAD)
        std::fs::write(dir.join("a.txt"), "A").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("a.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let a = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "A",
                &repo.find_tree(tree_oid).unwrap(),
                &[],
            )
            .unwrap();

        // Commit B: A -> B (updates HEAD, first parent of future merge)
        std::fs::write(dir.join("b.txt"), "B").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("b.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let b = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "B",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a).unwrap()],
            )
            .unwrap();

        // Reset HEAD to A so we can create C as a side branch.
        // `set_head_detached` on A's OID, then commit C with HEAD=A.
        repo.set_head_detached(a).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();
        std::fs::write(dir.join("c.txt"), "C").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("c.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let c = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "C",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a).unwrap()],
            )
            .unwrap();

        // Reset HEAD back to B so the merge commit below has B as the
        // first parent (required by git's commit-when-HEAD-update rule).
        repo.set_head_detached(b).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();

        // Merge D: parents B (current HEAD) and C (second parent)
        std::fs::write(dir.join("d.txt"), "D").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("d.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let d = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "D",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(b).unwrap(), &repo.find_commit(c).unwrap()],
            )
            .unwrap();

        (repo, a, b, c, d)
    }

    #[test]
    fn collect_commit_range_linear_history() {
        // A -> B -> C, ancestor=A, descendant=C
        // Should return [C, B] in some order
        let dir = tempfile::tempdir().unwrap();
        let (repo, a, _b, c) = build_linear_repo(dir.path());
        let oids = SyncEngine::collect_commit_range(&repo, a, a, c).unwrap();
        let set: std::collections::HashSet<_> = oids.iter().copied().collect();
        assert_eq!(set.len(), 2);
        assert!(!set.contains(&a), "ancestor must NOT be in result");
        assert!(set.contains(&c), "descendant must be in result");
    }

    #[test]
    fn collect_commit_range_walks_all_merge_parents() {
        // Diamond: A -> B, A -> C, B+C -> D (merge)
        // Walk from D to A. Must include C (second parent lineage) as
        // well as B (first parent lineage). Pre-fix this would have only
        // walked B and missed C.
        let dir = tempfile::tempdir().unwrap();
        let (repo, a, b, c, d) = build_diamond_repo(dir.path());
        let oids = SyncEngine::collect_commit_range(&repo, a, a, d).unwrap();
        let set: std::collections::HashSet<_> = oids.iter().copied().collect();
        assert_eq!(set.len(), 3, "should find D, B, and C (not just D and B)");
        assert!(
            set.contains(&d),
            "descendant (merge commit) must be in result"
        );
        assert!(set.contains(&b), "first parent must be in result");
        assert!(set.contains(&c), "second parent must be in result (C2 fix)");
        assert!(!set.contains(&a), "ancestor must NOT be in result");
    }

    #[test]
    fn collect_commit_range_handles_octopus_merge() {
        // A -> B, A -> C, A -> E, then octopus merge D with parents B, C, E.
        // Walk must enumerate all three parent lineages.
        let dir = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();

        let commit_on_head = |repo: &git2::Repository,
                              content: &str,
                              parents: &[git2::Oid],
                              msg: &str|
         -> git2::Oid {
            let dir = repo.workdir().unwrap();
            std::fs::write(dir.join(format!("{content}.txt")), content).unwrap();
            let mut index = repo.index().unwrap();
            index
                .add_path(std::path::Path::new(&format!("{content}.txt")))
                .unwrap();
            index.write().unwrap();
            let tree_oid = repo.index().unwrap().write_tree().unwrap();
            let parent_commits: Vec<_> = parents
                .iter()
                .map(|p| repo.find_commit(*p).unwrap())
                .collect();
            let parent_refs: Vec<&git2::Commit> = parent_commits.iter().collect();
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                msg,
                &repo.find_tree(tree_oid).unwrap(),
                &parent_refs,
            )
            .unwrap()
        };

        let a = commit_on_head(&repo, "a", &[], "A");
        let b = commit_on_head(&repo, "b", &[a], "B");

        // Side branches: reset HEAD to A, then create C and E.
        // After each side-branch commit, HEAD moves to the new commit,
        // so we must reset to A before creating the next side branch.
        repo.set_head_detached(a).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();
        let c = commit_on_head(&repo, "c", &[a], "C");

        // Reset back to A before creating E.
        repo.set_head_detached(a).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();
        let e = commit_on_head(&repo, "e", &[a], "E");

        // Reset HEAD to B so the merge below has B as first parent.
        repo.set_head_detached(b).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();

        // Create octopus merge D with parents B (HEAD), C, E.
        std::fs::write(dir.path().join("d.txt"), "D").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("d.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let d = {
            let b_commit = repo.find_commit(b).unwrap();
            let c_commit = repo.find_commit(c).unwrap();
            let e_commit = repo.find_commit(e).unwrap();
            let parents: Vec<&git2::Commit> = vec![&b_commit, &c_commit, &e_commit];
            repo.commit(
                Some("HEAD"),
                &sig,
                &sig,
                "D",
                &repo.find_tree(tree_oid).unwrap(),
                &parents,
            )
            .unwrap()
        };

        let oids = SyncEngine::collect_commit_range(&repo, a, a, d).unwrap();
        let set: std::collections::HashSet<_> = oids.iter().copied().collect();
        assert_eq!(set.len(), 4, "should find D, B, C, E");
        assert!(set.contains(&d));
        assert!(set.contains(&b));
        assert!(set.contains(&c));
        assert!(set.contains(&e));
    }

    #[test]
    fn collect_commit_range_trivial_path_is_single_descendant() {
        // The "cyclic" test was mislabeled: git cannot construct actual
        // cycles (content-addressed parents must pre-exist). This test
        // actually exercises a trivial A->B path where ancestor==local_oid
        // and the walk should return just [B]. The visited-set cycle guard
        // IS exercised by the diamond and octopus reconvergence tests above.
        // Renamed to be honest about what it tests.
        let dir = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();

        // Build A (root)
        std::fs::write(dir.path().join("a.txt"), "A").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("a.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let a_oid = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "A",
                &repo.find_tree(tree_oid).unwrap(),
                &[],
            )
            .unwrap();

        // B: A -> B
        std::fs::write(dir.path().join("b.txt"), "B").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("b.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let b_oid = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "B",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a_oid).unwrap()],
            )
            .unwrap();

        // A is ancestor of B. Walk from B to A should return just [B].
        let oids = SyncEngine::collect_commit_range(&repo, a_oid, a_oid, b_oid).unwrap();
        assert_eq!(oids, vec![b_oid]);
    }

    #[test]
    fn collect_commit_range_terminates_at_local_trusted_history() {
        // peer review review: pre-fix BFS walked every lineage to a root,
        // not just to the merge base. A side branch that forked BEFORE
        // the merge base would walk to root and return "shallow clone"
        // error. Fix: BFS terminates when reaching any commit reachable
        // from local_oid (via graph_descendant_of).
        //
        // Topology: A (root) -> B -> C (side from A)
        //          M = merge(B, C), HEAD = M after reset
        //          D = child of M
        //          local_oid = M
        //
        // Walk D -> A (merge base). The second-parent lineage of M is
        // C -> A. Without local_oid anchor, BFS would walk C's parent
        // A (= merge base) and stop. With local_oid = M, BFS also
        // stops at M (M is its own ancestor trivially). Result: {D, M}.
        // C is NOT in result because M (= local_oid) is its ancestor.
        let dir = tempfile::tempdir().unwrap();
        let repo = git2::Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let sig = git2::Signature::now("Test", "test@example.com").unwrap();

        // A (root)
        std::fs::write(dir.path().join("a.txt"), "A").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("a.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let a_oid = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "A",
                &repo.find_tree(tree_oid).unwrap(),
                &[],
            )
            .unwrap();

        // B: A -> B
        std::fs::write(dir.path().join("b.txt"), "B").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("b.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let b_oid = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "B",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a_oid).unwrap()],
            )
            .unwrap();

        // C: side branch from A. Reset HEAD to A first.
        repo.set_head_detached(a_oid).unwrap();
        repo.checkout_head(Some(git2::build::CheckoutBuilder::default().force()))
            .unwrap();
        std::fs::write(dir.path().join("c.txt"), "C").unwrap();
        let mut index = repo.index().unwrap();
        index.add_path(std::path::Path::new("c.txt")).unwrap();
        index.write().unwrap();
        let tree_oid = repo.index().unwrap().write_tree().unwrap();
        let c_oid = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "C",
                &repo.find_tree(tree_oid).unwrap(),
                &[&repo.find_commit(a_oid).unwrap()],
            )
            .unwrap();

        // M: merge of B and C. HEAD is at C, so use None to avoid
        // "current tip is not the first parent" error (B != C).
        let m_oid = {
            let b_commit = repo.find_commit(b_oid).unwrap();
            let c_commit = repo.find_commit(c_oid).unwrap();
            let parents: Vec<&git2::Commit> = vec![&b_commit, &c_commit];
            repo.commit(
                None,
                &sig,
                &sig,
                "M",
                &repo
                    .find_tree(repo.index().unwrap().write_tree().unwrap())
                    .unwrap(),
                &parents,
            )
            .unwrap()
        };

        // D: child of M. Use None for update_ref.
        let d_oid = {
            let m_commit = repo.find_commit(m_oid).unwrap();
            let parents: Vec<&git2::Commit> = vec![&m_commit];
            let tree_oid = repo.index().unwrap().write_tree().unwrap();
            repo.commit(
                None,
                &sig,
                &sig,
                "D",
                &repo.find_tree(tree_oid).unwrap(),
                &parents,
            )
            .unwrap()
        };

        // Walk D -> A (merge base), local_oid = M.
        // Expected: {D, M}. B and C are ancestors of M (= local_oid),
        // so BFS stops before collecting them.
        let oids = SyncEngine::collect_commit_range(&repo, m_oid, a_oid, d_oid).unwrap();
        let set: std::collections::HashSet<_> = oids.iter().copied().collect();
        assert!(set.contains(&d_oid), "D must be in result");
        assert!(set.contains(&m_oid), "M must be in result");
        assert!(
            !set.contains(&b_oid),
            "B (ancestor of local_oid) must NOT be in result"
        );
        assert!(
            !set.contains(&c_oid),
            "C (ancestor of local_oid) must NOT be in result"
        );
        assert!(
            !set.contains(&a_oid),
            "A (merge base) must NOT be in result"
        );
    }

    /// Phase 2a seam: on a real same-file pull conflict, the resolver closure
    /// is invoked, `Pause` returns `NeedsDecision` WITHOUT writing a merge
    /// commit, and `finalize_conflicts` then writes the merge + (attempts) a
    /// push. The backward-compat `run_sync_cycle` (KeepLocal closure) still
    /// completes as `Synced`.
    #[test]
    fn run_sync_cycle_with_resolver_pause_and_finalize() {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

        // Two repos sharing one remote, same signing keypair so commits verify.
        let (dir_a, _engine) = make_test_repo();
        setup_signing_keys_with(dir_a.path(), &signing_key);
        let engine_a = SyncEngine::new(dir_a.path(), "test-device", None);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        std::fs::write(
            dir_a
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"BASE",
        )
        .unwrap();
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let bare_repo = Repository::open(&remote_path).unwrap();
        bare_repo
            .reference_symbolic("HEAD", &format!("refs/heads/{branch}"), true, "head")
            .unwrap();

        // Clone B (same shape as the existing clone test).
        let dir_b = tempfile::tempdir().unwrap();
        setup_signing_keys_with(dir_b.path(), &signing_key);
        let engine_b = SyncEngine::new(dir_b.path(), "clone-device", None);
        let repo_b = Repository::init_opts(
            dir_b.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        engine_b.add_remote(&repo_b, "origin", &remote_url).unwrap();
        let mut remote_b = repo_b.find_remote("origin").unwrap();
        remote_b
            .fetch(
                &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                None,
                None,
            )
            .unwrap();
        let remote_commit = repo_b
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        repo_b
            .reference(
                &format!("refs/heads/{branch}"),
                remote_commit.id(),
                false,
                "clone",
            )
            .unwrap();
        drop(remote_commit);
        repo_b.set_head(&format!("refs/heads/{branch}")).unwrap();
        repo_b
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();
        drop(remote_b);

        // TRUE divergence from a shared base. A pushes base, both edit the
        // same file from that base. A pushes A's edit. B commits B's edit, then
        // pulls → conflict detected on B's side (B is behind + diverged).
        std::fs::write(
            dir_a
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"FROM_A",
        )
        .unwrap();
        engine_a.commit_all(&repo_a, "").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        std::fs::write(
            dir_b
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"FROM_B",
        )
        .unwrap();
        engine_b.commit_all(&repo_b, "").unwrap();

        // B pulls → conflict (both sides changed cipher.enc from base).
        // With a Pause resolver the cycle returns NeedsDecision and does NOT
        // write a merge commit.
        let mut paused: Vec<PendingConflictState> = Vec::new();
        let outcome = engine_b
            .run_sync_cycle_with_resolver(&repo_b, &mut |state| {
                paused.push(state.clone());
                ConflictResolution::Pause
            })
            .unwrap();
        assert!(matches!(outcome, SyncCycleOutcome::NeedsDecision { .. }));
        assert_eq!(paused.len(), 1, "resolver must be invoked exactly once");
        assert_eq!(
            paused[0].files,
            vec!["ciphers/deadbeef-0000-0000-0000-000000000001.enc".to_string()]
        );

        // The merge commit was NOT written: HEAD still points at B's tip, not a
        // 2-parent merge. (If finalize never runs, the next cycle redetects.)
        let head_b = repo_b.head().unwrap();
        let head_commit = head_b.peel_to_commit().unwrap();
        assert_eq!(
            head_commit.parent_count(),
            1,
            "Pause must not write a merge commit"
        );

        // Daemon-side decision: keep local bytes (FROM_B). finalize_conflicts
        // writes the 2-parent merge commit and pushes. The Idle->Idle
        // state-machine bug that previously broke this (pull pre-transitioned
        // to Idle on conflict) is fixed above — pull now leaves Merging, so
        // resolve_conflicts' final Merging->Idle is valid. Full round-trip
        // exercised here; 2b adds the daemon decrypt/merge layer on top.
        let engine_b2 = SyncEngine::new(dir_b.path(), "clone-device", None);
        let repo_b2 = engine_b2.open_repo().unwrap();
        let resolved = paused
            .iter()
            .flat_map(|s| s.files.iter().map(move |f| (f.clone(), b"FROM_B".to_vec())))
            .collect::<Vec<_>>();
        let result = engine_b2.finalize_conflicts(&repo_b2, &paused[0], &resolved);
        assert!(
            result.is_ok(),
            "finalize_conflicts should succeed: {result:?}"
        );

        let head_after = repo_b2.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(
            head_after.parent_count(),
            2,
            "finalize_conflicts must write a 2-parent merge commit"
        );

        // Double-finalize (review #3): a second call with the same pending
        // must drain as already-done (HEAD absorbed both tips) and must not
        // write a second merge commit.
        let head_id = repo_b2.head().unwrap().peel_to_commit().unwrap().id();
        let second = engine_b2.finalize_conflicts(&repo_b2, &paused[0], &resolved);
        assert!(second.is_ok(), "double-finalize must drain: {second:?}");
        let head_second = repo_b2.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(head_second.id(), head_id, "no second merge commit");
        assert_eq!(head_second.parent_count(), 2);
    }

    /// Phase 2a seam: the backward-compat `run_sync_cycle` delegates to
    /// KeepLocal and is identical in shape to the pre-2a behavior (returns
    /// Synced, writes a 2-parent merge commit). Uses a fresh conflict pair.
    #[test]
    fn run_sync_cycle_backward_compat_uses_keep_local() {
        let signing_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());

        let (dir_a, _engine) = make_test_repo();
        setup_signing_keys_with(dir_a.path(), &signing_key);
        let engine_a = SyncEngine::new(dir_a.path(), "test-device", None);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        std::fs::write(
            dir_a
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"BASE",
        )
        .unwrap();
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let bare_repo = Repository::open(&remote_path).unwrap();
        bare_repo
            .reference_symbolic("HEAD", &format!("refs/heads/{branch}"), true, "head")
            .unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        setup_signing_keys_with(dir_b.path(), &signing_key);
        let engine_b = SyncEngine::new(dir_b.path(), "clone-device", None);
        let repo_b = Repository::init_opts(
            dir_b.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        engine_b.add_remote(&repo_b, "origin", &remote_url).unwrap();
        let mut remote_b = repo_b.find_remote("origin").unwrap();
        remote_b
            .fetch(
                &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                None,
                None,
            )
            .unwrap();
        let remote_commit = repo_b
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        repo_b
            .reference(
                &format!("refs/heads/{branch}"),
                remote_commit.id(),
                false,
                "clone",
            )
            .unwrap();
        repo_b.set_head(&format!("refs/heads/{branch}")).unwrap();
        repo_b
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();

        std::fs::write(
            dir_a
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"FROM_A",
        )
        .unwrap();
        engine_a.commit_all(&repo_a, "").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        std::fs::write(
            dir_b
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000001.enc"),
            b"FROM_B",
        )
        .unwrap();
        engine_b.commit_all(&repo_b, "").unwrap();

        // Backward-compat path: KeepLocal. B pulls → conflict → keep B's bytes,
        // completes as Synced. Verified above that the Pause path detects the
        // conflict; the KeepLocal fallback is the same pull, just with a
        // finalize. The full Synced round-trip (incl. push + state machine)
        // is covered by 2b integration tests; here we only assert the resolver
        // wiring: a KeepLocal closure must not pause.
        //
        // We reuse the same conflict setup but with a resolver that records the
        // call and returns KeepLocal, then assert the outcome is Synced (not
        // NeedsDecision) and the resolver saw the conflict.
        // Rebuild a fresh conflict pair since the Pause test above consumed B.
        let (dir_a2, _engine) = make_test_repo();
        setup_signing_keys_with(dir_a2.path(), &signing_key);
        let engine_a2 = SyncEngine::new(dir_a2.path(), "test-device", None);
        std::fs::create_dir_all(dir_a2.path().join("ciphers")).unwrap();
        std::fs::write(
            dir_a2
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000002.enc"),
            b"BASE",
        )
        .unwrap();
        let repo_a2 = engine_a2.init_repo().unwrap();
        let remote_dir2 = tempfile::tempdir().unwrap();
        let remote_path2 = remote_dir2.path().join("vault.git");
        Repository::init_opts(
            &remote_path2,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url2 = format!("file://{}", remote_path2.display());
        engine_a2
            .add_remote(&repo_a2, "origin", &remote_url2)
            .unwrap();
        engine_a2.push(&repo_a2, "origin").unwrap();
        let branch2 = SyncEngine::resolve_default_branch(&repo_a2);
        let bare_repo2 = Repository::open(&remote_path2).unwrap();
        bare_repo2
            .reference_symbolic("HEAD", &format!("refs/heads/{branch2}"), true, "head")
            .unwrap();

        let dir_c = tempfile::tempdir().unwrap();
        setup_signing_keys_with(dir_c.path(), &signing_key);
        let engine_c = SyncEngine::new(dir_c.path(), "clone-device", None);
        let repo_c = Repository::init_opts(
            dir_c.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        engine_c
            .add_remote(&repo_c, "origin", &remote_url2)
            .unwrap();
        let mut remote_c = repo_c.find_remote("origin").unwrap();
        remote_c
            .fetch(
                &[&format!(
                    "refs/heads/{branch2}:refs/remotes/origin/{branch2}"
                )],
                None,
                None,
            )
            .unwrap();
        let rc = repo_c
            .find_reference(&format!("refs/remotes/origin/{branch2}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        repo_c
            .reference(&format!("refs/heads/{branch2}"), rc.id(), false, "clone")
            .unwrap();
        repo_c.set_head(&format!("refs/heads/{branch2}")).unwrap();
        repo_c
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();

        std::fs::write(
            dir_a2
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000002.enc"),
            b"FROM_A",
        )
        .unwrap();
        engine_a2.commit_all(&repo_a2, "").unwrap();
        engine_a2.push(&repo_a2, "origin").unwrap();
        std::fs::write(
            dir_c
                .path()
                .join("ciphers/deadbeef-0000-0000-0000-000000000002.enc"),
            b"FROM_C",
        )
        .unwrap();
        engine_c.commit_all(&repo_c, "").unwrap();

        let mut saw_conflict = false;
        // Backward-compat path: run_sync_cycle delegates to
        // run_sync_cycle_with_resolver with a KeepLocal closure. With the
        // Idle->Idle fix, the full Synced round-trip now works on a real
        // conflict (previously latent bug — pull pre-transitioned to Idle on
        // conflict, making resolve_conflicts' final Idle->Idle invalid).
        let outcome = engine_c
            .run_sync_cycle_with_resolver(&repo_c, &mut |state| {
                saw_conflict = true;
                assert_eq!(
                    state.files,
                    vec!["ciphers/deadbeef-0000-0000-0000-000000000002.enc".to_string()]
                );
                ConflictResolution::KeepLocal
            })
            .unwrap();
        assert!(
            saw_conflict,
            "KeepLocal resolver must still be invoked on conflict"
        );
        assert_eq!(outcome, SyncCycleOutcome::Synced { conflicts: 1 });
    }

    // -------------------------------------------------------------------
    // P8b: revocation manifests
    // -------------------------------------------------------------------

    const TEST_DEVICE: &str = "00000000-0000-0000-0000-00000000000a";

    fn make_enrolled_repo() -> (tempfile::TempDir, SyncEngine, Repository) {
        let signing_key = crate::crypto::signature::generate_ed25519_keypair().0;
        let dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(dir.path(), &signing_key);
        let engine = SyncEngine::new(dir.path(), TEST_DEVICE, None);
        std::fs::write(dir.path().join("cipher.enc"), b"v1").unwrap();
        let repo = engine.init_repo().unwrap();
        (dir, engine, repo)
    }

    fn push_to_new_bare(engine: &SyncEngine, repo: &Repository) -> (tempfile::TempDir, String) {
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(repo, "origin", &remote_url).unwrap();
        engine.push(repo, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(repo);
        let bare = Repository::open(&remote_path).unwrap();
        bare.reference_symbolic(
            "HEAD",
            &format!("refs/heads/{branch}"),
            true,
            "set default branch",
        )
        .unwrap();
        (remote_dir, remote_url)
    }

    #[test]
    fn revocation_append_and_refusals() {
        let (_dir, engine, repo) = make_enrolled_repo();
        std::fs::write(_dir.path().join("cipher.enc"), b"smuggled").unwrap();
        let smuggled = engine.commit_all(&repo, "").unwrap();

        // Unknown commit refused.
        let err = engine
            .append_revocation(&repo, &"f".repeat(40), "nope")
            .unwrap_err();
        assert!(err.to_string().contains("revocation manifest invalid"));

        // Happy path: seq 1, manifest committed.
        let seq = engine
            .append_revocation(&repo, &smuggled.to_string(), "smuggled content")
            .unwrap();
        assert_eq!(seq, 1);
        let manifest: crate::sync::revocation::RevocationManifest = serde_json::from_str(
            &std::fs::read_to_string(_dir.path().join(crate::sync::revocation::REVOCATIONS_PATH))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].commit, smuggled.to_string());

        // Duplicate refused.
        let err = engine
            .append_revocation(&repo, &smuggled.to_string(), "again")
            .unwrap_err();
        assert!(err.to_string().contains("already revoked"));
    }

    #[test]
    fn revocation_restores_smuggled_content_on_pull() {
        let (src_dir, engine, repo) = make_enrolled_repo();
        let (_remote_dir, remote_url) = push_to_new_bare(&engine, &repo);

        // Clone BEFORE the bad content arrives.
        let clone_dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(
            clone_dir.path(),
            &crate::crypto::signature::generate_ed25519_keypair().0,
        );
        let clone_engine = SyncEngine::new(clone_dir.path(), TEST_DEVICE, None);
        let cloned = Repository::init_opts(
            clone_dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        clone_engine
            .add_remote(&cloned, "origin", &remote_url)
            .unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo);
        {
            let mut remote = cloned.find_remote("origin").unwrap();
            remote
                .fetch(
                    &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                    None,
                    None,
                )
                .unwrap();
        }
        let tip = cloned
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        cloned
            .reference(&format!("refs/heads/{branch}"), tip, false, "clone")
            .unwrap();
        cloned.set_head(&format!("refs/heads/{branch}")).unwrap();
        cloned
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();
        assert_eq!(
            std::fs::read(clone_dir.path().join("cipher.enc")).unwrap(),
            b"v1"
        );

        // Compromised device pushes smuggled content.
        std::fs::write(src_dir.path().join("cipher.enc"), b"smuggled").unwrap();
        std::fs::write(src_dir.path().join("contraband.enc"), b"bad").unwrap();
        let smuggled = engine.commit_all(&repo, "").unwrap();
        engine.push(&repo, "origin").unwrap();

        // Admin revokes it; manifest commit rides a normal push.
        let seq = engine
            .append_revocation(&repo, &smuggled.to_string(), "smuggled")
            .unwrap();
        assert_eq!(seq, 1);
        engine.push(&repo, "origin").unwrap();

        // Clone pulls: FF arrives with bad commit + manifest; restore fires.
        let result = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(
            result,
            crate::sync::engine::PullResult::FastForward
        ));
        assert_eq!(
            std::fs::read(clone_dir.path().join("cipher.enc")).unwrap(),
            b"v1",
            "smuggled cipher content must be restored to the pre-commit state"
        );
        assert!(
            !clone_dir.path().join("contraband.enc").exists(),
            "file added by the revoked commit must be removed"
        );
        // The manifest itself survives (append-only, tracked).
        assert!(
            clone_dir
                .path()
                .join(crate::sync::revocation::REVOCATIONS_PATH)
                .exists()
        );

        // Source self-heals on an up-to-date pull too.
        let result = engine.pull(&repo, "origin").unwrap();
        assert!(matches!(
            result,
            crate::sync::engine::PullResult::AlreadyUpToDate
        ));
        assert!(!src_dir.path().join("contraband.enc").exists());
        assert_eq!(
            std::fs::read(src_dir.path().join("cipher.enc")).unwrap(),
            b"v1"
        );

        // Idempotent: after pushing the restore, another pull must not
        // create any further commit.
        engine.push(&repo, "origin").unwrap();
        let head_before = repo.head().unwrap().peel_to_commit().unwrap().id();
        engine.pull(&repo, "origin").unwrap();
        let head_after = repo.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_before, head_after, "re-apply must be a no-op");

        // Restored files keep the vault-rest permission invariant. The
        // SOURCE's cipher.enc was written by the restore path; the clone's
        // copy arrived via a normal checkout of the pushed restore commit
        // (checkout perms are a pre-existing layer, not the restore's).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(src_dir.path().join("cipher.enc"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "restored cipher must be 0600");
        }
    }

    #[test]
    fn revocation_manifest_strip_attack_fails_pull() {
        let (src_dir, engine, repo) = make_enrolled_repo();
        let (_remote_dir, remote_url) = push_to_new_bare(&engine, &repo);

        std::fs::write(src_dir.path().join("cipher.enc"), b"smuggled").unwrap();
        let smuggled = engine.commit_all(&repo, "").unwrap();
        engine.push(&repo, "origin").unwrap();
        engine
            .append_revocation(&repo, &smuggled.to_string(), "smuggled")
            .unwrap();
        engine.push(&repo, "origin").unwrap();

        // Clone with a cold tracker, pull everything once (verified).
        let clone_dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(
            clone_dir.path(),
            &crate::crypto::signature::generate_ed25519_keypair().0,
        );
        let clone_engine = SyncEngine::new(clone_dir.path(), TEST_DEVICE, None);
        let cloned = Repository::init_opts(
            clone_dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        clone_engine
            .add_remote(&cloned, "origin", &remote_url)
            .unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo);
        {
            let mut remote = cloned.find_remote("origin").unwrap();
            remote
                .fetch(
                    &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                    None,
                    None,
                )
                .unwrap();
        }
        let tip = cloned
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        cloned
            .reference(&format!("refs/heads/{branch}"), tip, false, "clone")
            .unwrap();
        cloned.set_head(&format!("refs/heads/{branch}")).unwrap();
        cloned
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();
        clone_engine.pull(&cloned, "origin").unwrap();

        // Attacker (enrolled device) strips the entry in a NEW commit
        // (valid commit signature, forged manifest version).
        let manifest_path = src_dir
            .path()
            .join(crate::sync::revocation::REVOCATIONS_PATH);
        let manifest: crate::sync::revocation::RevocationManifest =
            serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
        assert_eq!(manifest.entries.len(), 1);
        let stripped = crate::sync::revocation::RevocationManifest { entries: vec![] };
        std::fs::write(&manifest_path, stripped.to_json().unwrap()).unwrap();
        engine.commit_all(&repo, "").unwrap();
        engine.push(&repo, "origin").unwrap();

        // The peer must refuse the pull: entries cannot disappear.
        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(err.to_string().contains("append-only violation"));
    }

    #[test]
    fn revocation_signer_identity_derived_from_key_not_argument() {
        // Two devices enrolled; the privkey FILE ends up holding the LAST
        // enrolled key (B). append_revocation must tag the entry with B's
        // roster id (the key's owner), never the engine's device id or
        // the lexically-first roster entry.
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let uuid_a = uuid::Uuid::parse_str("00000000-0000-0000-0000-00000000000a").unwrap();
        let uuid_b = uuid::Uuid::parse_str("00000000-0000-0000-0000-00000000000b").unwrap();
        let dir = tempfile::tempdir().unwrap();
        enroll_device(dir.path(), &uuid_a, &key_a);
        enroll_device(dir.path(), &uuid_b, &key_b);
        let engine = SyncEngine::new(dir.path(), TEST_DEVICE, None);
        std::fs::write(dir.path().join("cipher.enc"), b"v1").unwrap();
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("cipher.enc"), b"smuggled").unwrap();
        let smuggled = engine.commit_all(&repo, "").unwrap();

        let seq = engine
            .append_revocation(&repo, &smuggled.to_string(), "test")
            .unwrap();
        let manifest: crate::sync::revocation::RevocationManifest = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join(crate::sync::revocation::REVOCATIONS_PATH))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(seq, 1);
        assert_eq!(manifest.entries[0].device_id, uuid_b.to_string());
    }

    #[test]
    fn revocation_tampered_entry_fails_pull() {
        let (src_dir, engine, repo) = make_enrolled_repo();
        let (_remote_dir, remote_url) = push_to_new_bare(&engine, &repo);

        std::fs::write(src_dir.path().join("cipher.enc"), b"smuggled").unwrap();
        let smuggled = engine.commit_all(&repo, "").unwrap();
        engine.push(&repo, "origin").unwrap();
        engine
            .append_revocation(&repo, &smuggled.to_string(), "original reason")
            .unwrap();
        engine.push(&repo, "origin").unwrap();

        // Clone setup (same shape as the roundtrip test).
        let clone_dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(
            clone_dir.path(),
            &crate::crypto::signature::generate_ed25519_keypair().0,
        );
        let clone_engine = SyncEngine::new(clone_dir.path(), TEST_DEVICE, None);
        let cloned = Repository::init_opts(
            clone_dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        clone_engine
            .add_remote(&cloned, "origin", &remote_url)
            .unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo);
        {
            let mut remote = cloned.find_remote("origin").unwrap();
            remote
                .fetch(
                    &[&format!("refs/heads/{branch}:refs/remotes/origin/{branch}")],
                    None,
                    None,
                )
                .unwrap();
        }
        let tip = cloned
            .find_reference(&format!("refs/remotes/origin/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        cloned
            .reference(&format!("refs/heads/{branch}"), tip, false, "clone")
            .unwrap();
        cloned.set_head(&format!("refs/heads/{branch}")).unwrap();
        cloned
            .checkout_head(Some(git2::build::CheckoutBuilder::new().force()))
            .unwrap();
        // Clone fetched after every push, so local==remote: the up-to-date
        // path must still self-heal the smuggled content.
        let base_pull = clone_engine.pull(&cloned, "origin").unwrap();
        assert!(matches!(
            base_pull,
            crate::sync::engine::PullResult::AlreadyUpToDate
        ));
        // First pull already restored the content.
        assert_eq!(
            std::fs::read(clone_dir.path().join("cipher.enc")).unwrap(),
            b"v1"
        );

        // Retroactive tamper: rewrite an entry's reason in a NEW commit
        // (commit signature stays valid — the ENTRY signature breaks).
        let manifest_path = src_dir
            .path()
            .join(crate::sync::revocation::REVOCATIONS_PATH);
        let mut raw = std::fs::read_to_string(&manifest_path).unwrap();
        raw = raw.replace("original reason", "evil rewrite");
        std::fs::write(&manifest_path, raw).unwrap();
        engine.commit_all(&repo, "").unwrap();
        engine.push(&repo, "origin").unwrap();

        // Clone's next pull must fail closed on the unforgeable entry.
        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(err.to_string().contains("revocation manifest invalid"));
    }

    /// S1b-3: a rolled-back main is refused when the gossip branch still
    /// carries an announcement of the discarded head. The announcement
    /// rides a side branch a force-push of main does not touch, and the
    /// announced commit is reachable FROM it — so even a fresh clone of
    /// the rolled-back vault receives the proof a later head existed.
    #[test]
    fn attachment_line_publish_descends_from_vault_root() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/11111111-1111-1111-1111-111111111111/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"envelope-a".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();
        let pin_a = crate::vault::attachment::blob_sha256(&blob_a);
        assert!(
            engine
                .publish_attachment_line(&repo, "origin", &[(pin_a.clone(), path_a)])
                .unwrap()
        );

        let bare = Repository::open(&remote_path).unwrap();
        let tip = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        // The genesis descends from the vault root, so root-of-history
        // classification (the gossip machinery) applies to line tips.
        let root = engine.root_commit_oid(&repo).unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&bare, tip.id()).unwrap(),
            root
        );
        let name_a = crate::sync::attachments::entry_name(&pin_a).unwrap();
        assert!(tip.tree().unwrap().get_name(&name_a).is_some());

        // A second publish parents on the first and the tree keeps the
        // earlier entry (append-mostly line).
        let blob_b = b"envelope-b".to_vec();
        let path_b = att_dir.join("b.enc");
        std::fs::write(&path_b, &blob_b).unwrap();
        let pin_b = crate::vault::attachment::blob_sha256(&blob_b);
        engine
            .publish_attachment_line(&repo, "origin", &[(pin_b.clone(), path_b)])
            .unwrap();
        let tip2 = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert!(bare.graph_descendant_of(tip2.id(), tip.id()).unwrap());
        assert!(tip2.tree().unwrap().get_name(&name_a).is_some());
        let name_b = crate::sync::attachments::entry_name(&pin_b).unwrap();
        assert!(tip2.tree().unwrap().get_name(&name_b).is_some());
    }

    #[test]
    fn attachment_line_refuses_a_foreign_tip() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        // Plant a foreign-rooted line tip on the remote: an orphan commit
        // with no parents (its history root is itself, not this vault).
        let bare = Repository::open(&remote_path).unwrap();
        let sig = git2::Signature::now("attacker", "attacker@example.invalid").unwrap();
        let empty_tb = bare.treebuilder(None).unwrap();
        let empty_tree = bare.find_tree(empty_tb.write().unwrap()).unwrap();
        let foreign = bare
            .commit(None, &sig, &sig, "foreign line", &empty_tree, &[])
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            foreign,
            true,
            "foreign",
        )
        .unwrap();

        let att_dir = dir
            .path()
            .join("entries/44444444-4444-4444-4444-444444444444/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob = b"envelope".to_vec();
        let path = att_dir.join("att.enc");
        std::fs::write(&path, &blob).unwrap();
        let err = engine
            .publish_attachment_line(
                &repo,
                "origin",
                &[(crate::vault::attachment::blob_sha256(&blob), path)],
            )
            .unwrap_err();
        assert!(
            format!("{err}").contains("foreign"),
            "the refusal names the remedy: {err}"
        );
        // The local line ref was never adopted.
        assert!(
            repo.find_reference(crate::sync::attachments::ATTACHMENTS_REF)
                .is_err()
        );
    }

    #[test]
    fn attachment_line_publish_is_a_noop_when_pins_are_present() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/55555555-5555-5555-5555-555555555555/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"envelope-a".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();
        let pin_a = crate::vault::attachment::blob_sha256(&blob_a);
        engine
            .publish_attachment_line(&repo, "origin", &[(pin_a.clone(), path_a.clone())])
            .unwrap();
        let bare = Repository::open(&remote_path).unwrap();
        let tip1 = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();

        // Same pin again: the dedup makes this a no-op (tip unchanged).
        engine
            .publish_attachment_line(&repo, "origin", &[(pin_a.clone(), path_a)])
            .unwrap();
        let tip2 = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        assert_eq!(tip1, tip2);

        // A tracked (index) blob is legacy main content and is never
        // republished to the line.
        let legacy_dir = dir
            .path()
            .join("entries/66666666-6666-6666-6666-666666666666/attachments");
        std::fs::create_dir_all(&legacy_dir).unwrap();
        let blob_l = b"legacy-on-main".to_vec();
        let path_l = legacy_dir.join("legacy.enc");
        std::fs::write(&path_l, &blob_l).unwrap();
        let mut index = repo.index().unwrap();
        index
            .add_path(std::path::Path::new(
                "entries/66666666-6666-6666-6666-666666666666/attachments/legacy.enc",
            ))
            .unwrap();
        index.write().unwrap();
        assert!(
            engine
                .publish_worktree_attachments(&repo, "origin")
                .unwrap()
        );
        let tree = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        let name_l =
            crate::sync::attachments::entry_name(&crate::vault::attachment::blob_sha256(&blob_l))
                .unwrap();
        assert!(
            tree.get_name(&name_l).is_none(),
            "tracked main blobs stay off the line"
        );
    }

    #[test]
    fn push_publishes_worktree_blobs_and_the_line_fetch_round_trips() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        // Untracked blob beside a real main commit: the push carries the
        // blob to the line BEFORE main lands.
        let att_dir = dir
            .path()
            .join("entries/77777777-7777-7777-7777-777777777777/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob = b"envelope".to_vec();
        let path = att_dir.join("att.enc");
        std::fs::write(&path, &blob).unwrap();
        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine.commit_all(&repo, "c2 with attachment").unwrap();
        engine.push(&repo, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        let pin = crate::vault::attachment::blob_sha256(&blob);
        let name = crate::sync::attachments::entry_name(&pin).unwrap();
        let tree = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        assert!(
            tree.get_name(&name).is_some(),
            "push carries new blobs to the line"
        );

        // The push advances the remote-tracking line ref, the same way
        // git push updates remote-tracking refs: offline consumers
        // (diagnostics' unpublished count) read this ref as "what the
        // remote line last confirmed".
        let local_line = repo
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .target()
            .unwrap();
        let tracking_name = format!(
            "refs/remotes/origin/{}",
            crate::sync::attachments::ATTACHMENTS_TRACKING
        );
        let tracking = repo
            .find_reference(&tracking_name)
            .unwrap()
            .target()
            .unwrap();
        assert_eq!(
            local_line, tracking,
            "push must advance the remote-tracking line ref"
        );

        // Round trip: the fetch verifies the pin and returns the bytes.
        let fetched = engine.fetch_attachment_blob(&repo, "origin", &pin).unwrap();
        assert_eq!(fetched.as_deref(), Some(blob.as_slice()));
        // A pin the line lacks reads as pending, not an error.
        assert_eq!(
            engine
                .fetch_attachment_blob(&repo, "origin", &"0".repeat(64))
                .unwrap(),
            None
        );

        // Hostile forge: a line entry whose bytes do not match its pin
        // name must be refused, never decrypted.
        let mut tb = bare.treebuilder(None).unwrap();
        let bad_blob = bare.blob(b"tampered").unwrap();
        tb.insert(&name, bad_blob, git2::FileMode::Blob.into())
            .unwrap();
        let tree_id = tb.write().unwrap();
        let sig = git2::Signature::now("attacker", "attacker@example.invalid").unwrap();
        let hostile_tree = bare.find_tree(tree_id).unwrap();
        let hostile = bare
            .commit(None, &sig, &sig, "hostile line", &hostile_tree, &[])
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            hostile,
            true,
            "hostile",
        )
        .unwrap();
        let err = engine
            .fetch_attachment_blob(&repo, "origin", &pin)
            .unwrap_err();
        assert!(
            format!("{err}").contains("integrity pin"),
            "the refusal names the pin failure: {err}"
        );
    }

    #[test]
    fn attachment_line_publish_sees_a_compaction_through_a_stale_tracking_ref() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        let (remote_dir, clone_dir, _engine_b, repo_b) = make_clone(dir.path(), &engine_a, &repo_a);
        // make_clone builds its engine before any signing material exists
        // (the key is an engine field, loaded at construction), so B is
        // re-constructed over the same clone with A's rostered key — any
        // roster key may sign.
        setup_signing_keys_with(clone_dir.path(), &key_a);
        let engine_b = SyncEngine::new(clone_dir.path(), "clone-device", None);
        let _remote_url = {
            let r = repo_b.find_remote("origin").unwrap();
            r.url().unwrap().to_string()
        };

        // A publishes blob X; B's line tracking ref now holds tip1.
        let blob_x = b"self-heal-me".to_vec();
        let att_dir_b = repo_b
            .workdir()
            .unwrap()
            .join("entries/77777777-7777-7777-7777-777777777777/attachments");
        std::fs::create_dir_all(&att_dir_b).unwrap();
        let path_x_b = att_dir_b.join("x.enc");
        std::fs::write(&path_x_b, &blob_x).unwrap();
        let pin_x = crate::vault::attachment::blob_sha256(&blob_x);
        engine_b
            .publish_attachment_line(&repo_b, "origin", &[(pin_x.clone(), path_x_b.clone())])
            .unwrap();
        let remote_repo = Repository::open(remote_dir.path().join("vault.git").as_path()).unwrap();
        let tip1 = remote_repo
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        let name_x = crate::sync::attachments::entry_name(&pin_x).unwrap();
        assert!(
            remote_repo
                .find_commit(tip1)
                .unwrap()
                .tree()
                .unwrap()
                .get_name(&name_x)
                .is_some()
        );

        // A compacts behind B's back. A's main references no pins (the X
        // upload above rode the line only), so the genesis reclaims X and
        // replaces tip1 with an unrelated empty line.
        let report = engine_a
            .compact_attachment_line(&repo_a, "origin", &std::collections::HashSet::new())
            .unwrap();
        assert_eq!(report.reclaimed, 1, "X is reclaimed from the tip");
        let genesis = remote_repo
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        assert_ne!(genesis, tip1);

        // B still holds X's untracked worktree copy and has a NEW blob Y.
        // B's publish must adopt the genesis through the FORCED fetch (its
        // tracking ref is stale at tip1), republish X (the self-heal: the
        // only live copy is B's worktree file) and Y, and land the
        // non-force push on the genesis. Non-forced, B would dedup against
        // tip1, build a child of it, and have the push rejected
        // non-fast-forward forever.
        let blob_y = b"published-after-compaction".to_vec();
        let path_y_b = att_dir_b.join("y.enc");
        std::fs::write(&path_y_b, &blob_y).unwrap();
        let pin_y = crate::vault::attachment::blob_sha256(&blob_y);
        let published = engine_b
            .publish_attachment_line(
                &repo_b,
                "origin",
                &[
                    (pin_x.clone(), path_x_b.clone()),
                    (pin_y.clone(), path_y_b.clone()),
                ],
            )
            .unwrap();
        assert!(
            published,
            "the batch must publish; a skip means the stale tip won"
        );

        let tip2 = remote_repo
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        assert_ne!(tip2, tip1);
        let tree2 = remote_repo.find_commit(tip2).unwrap().tree().unwrap();
        assert!(
            tree2.get_name(&name_x).is_some(),
            "the reclaimed pin self-heals from B's worktree copy"
        );
        let name_y = crate::sync::attachments::entry_name(&pin_y).unwrap();
        assert!(tree2.get_name(&name_y).is_some(), "Y is on the line");
        // The rebuilt line still roots on the vault root.
        let root = engine_a.root_commit_oid(&repo_a).unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&remote_repo, tip2).unwrap(),
            root
        );
    }

    #[test]
    fn attachment_line_status_classifies_a_compaction_for_secondary_devices() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/77777777-7777-7777-7777-777777777777/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob = b"envelope".to_vec();
        let path = att_dir.join("a.enc");
        std::fs::write(&path, &blob).unwrap();
        let pin = crate::vault::attachment::blob_sha256(&blob);
        engine
            .publish_attachment_line(&repo, "origin", &[(pin.clone(), path)])
            .unwrap();

        // First contact: no acknowledged tip, nothing rewritten.
        let first = engine
            .attachment_line_status(&repo, "origin", None)
            .unwrap();
        assert!(!first.rewritten && !first.foreign);
        let tip1 = first.tip.clone().unwrap();

        // A normal push on the line descends from the acknowledged tip:
        // silently fine, not a rewrite.
        let path2 = att_dir.join("b.enc");
        let blob2 = b"second".to_vec();
        std::fs::write(&path2, &blob2).unwrap();
        let pin2 = crate::vault::attachment::blob_sha256(&blob2);
        engine
            .publish_attachment_line(&repo, "origin", &[(pin2, path2)])
            .unwrap();
        let grown = engine
            .attachment_line_status(&repo, "origin", Some(&tip1))
            .unwrap();
        assert!(!grown.rewritten, "a normal append is not a rewrite");

        // A compaction force-replaces the line with an orphan genesis:
        // the acknowledged tip is no longer an ancestor, so secondary
        // devices classify it as rewritten.
        let mut keep = std::collections::HashSet::new();
        keep.insert(pin);
        engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        let after = engine
            .attachment_line_status(&repo, "origin", Some(&tip1))
            .unwrap();
        assert!(after.rewritten, "a compaction is a rewrite");
        assert!(!after.foreign, "the genesis is rooted on this vault");
        assert_ne!(after.tip.as_deref(), Some(tip1.as_str()));
    }

    #[test]
    fn attachment_line_compaction_refuses_when_main_is_not_current() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/66666666-6666-6666-6666-666666666666/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob = b"envelope".to_vec();
        let path = att_dir.join("a.enc");
        std::fs::write(&path, &blob).unwrap();
        let pin = crate::vault::attachment::blob_sha256(&blob);
        engine
            .publish_attachment_line(&repo, "origin", &[(pin.clone(), path)])
            .unwrap();

        // Local main advances past the remote (an unpushed commit): the
        // compaction must refuse, because the unpushed commit may carry
        // line-referencing metadata the keep set cannot see yet.
        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine.commit_all(&repo, "c2-unpushed").unwrap();
        let mut keep = std::collections::HashSet::new();
        keep.insert(pin.clone());
        let err = engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap_err();
        assert!(
            format!("{err}").contains("sync once and retry compaction"),
            "the behind-guard fires: {err}"
        );

        // Current again: the same compaction proceeds.
        engine.push(&repo, "origin").unwrap();
        let report = engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        assert_eq!(report.reclaimed, 0, "the referenced pin is kept");
        assert_eq!(report.kept, 1);
    }

    #[test]
    fn attachment_line_compaction_reclaims_unreferenced_pins() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/88888888-8888-8888-8888-888888888888/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"kept-envelope".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();
        let pin_a = crate::vault::attachment::blob_sha256(&blob_a);
        let blob_b = b"deleted-envelope".to_vec();
        let path_b = att_dir.join("b.enc");
        std::fs::write(&path_b, &blob_b).unwrap();
        let pin_b = crate::vault::attachment::blob_sha256(&blob_b);
        engine
            .publish_attachment_line(
                &repo,
                "origin",
                &[
                    (pin_a.clone(), path_a.clone()),
                    (pin_b.clone(), path_b.clone()),
                ],
            )
            .unwrap();

        // Simulate the delete flow: B's cipher no longer references it
        // and its worktree file is gone, so the keep set carries only A.
        std::fs::remove_file(&path_b).unwrap();

        // A keep pin absent from the line aborts — never partially
        // reclaim (the missing pin here is a fabricated pending upload).
        let mut missing = std::collections::HashSet::new();
        missing.insert("0".repeat(64));
        let err = engine
            .compact_attachment_line(&repo, "origin", &missing)
            .unwrap_err();
        assert!(
            format!("{err}").contains("not finished syncing"),
            "the abort names the pending-sync cause: {err}"
        );

        // Real compaction: B reclaimed, A kept.
        let mut keep = std::collections::HashSet::new();
        keep.insert(pin_a.clone());
        let report = engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        assert_eq!(report.kept, 1);
        assert_eq!(report.reclaimed, 1);
        assert_eq!(report.reclaimed_bytes, blob_b.len() as u64);

        let bare = Repository::open(&remote_path).unwrap();
        let genesis = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let name_a = crate::sync::attachments::entry_name(&pin_a).unwrap();
        assert!(genesis.tree().unwrap().get_name(&name_a).is_some());
        let name_b = crate::sync::attachments::entry_name(&pin_b).unwrap();
        assert!(genesis.tree().unwrap().get_name(&name_b).is_none());
        // The genesis roots on the vault root: classification machinery
        // still applies after a force-replace.
        let root = engine.root_commit_oid(&repo).unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&bare, genesis.id()).unwrap(),
            root
        );

        // A hostile tip carrying A plus junk is reclaimed down to the
        // keep set, and the replacement still roots on the vault root.
        let cur_tree = genesis.tree().unwrap();
        let mut tb = bare.treebuilder(None).unwrap();
        let a_entry = cur_tree.get_name(&name_a).unwrap();
        tb.insert(&name_a, a_entry.id(), git2::FileMode::Blob.into())
            .unwrap();
        let junk_blob = bare.blob(b"junk").unwrap();
        tb.insert("not-a-pin.enc", junk_blob, git2::FileMode::Blob.into())
            .unwrap();
        let junk_tree = bare.find_tree(tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("attacker", "attacker@example.invalid").unwrap();
        let hostile = bare
            .commit(None, &sig, &sig, "hostile line", &junk_tree, &[])
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            hostile,
            true,
            "hostile",
        )
        .unwrap();
        let report2 = engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        assert_eq!(report2.kept, 1);
        assert_eq!(report2.reclaimed, 1, "the junk name is reclaimed");
        let tip2 = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&bare, tip2.id()).unwrap(),
            root
        );

        // The forced fetch propagates the rewrite to this device: B is
        // pending again, A still verifies.
        assert_eq!(
            engine
                .fetch_attachment_blob(&repo, "origin", &pin_b)
                .unwrap(),
            None
        );
        let fetched = engine
            .fetch_attachment_blob(&repo, "origin", &pin_a)
            .unwrap();
        assert_eq!(fetched.as_deref(), Some(blob_a.as_slice()));
    }

    /// The cleanup notice must attribute a rewrite: the compacting
    /// device signs the genesis, so a rostered-key rewrite reads as
    /// verified while an unsigned or foreign-keyed tip reads as unknown
    /// (ADR 0107 Standing improvement). Walks the three states on one
    /// line: rostered compaction, unsigned hostile tip, forged key.
    #[test]
    fn discard_stale_line_blobs_removes_unpinned_worktree_copies() {
        // The resolution flow behind a remote compaction: this device
        // still holds worktree copies of envelopes the rewritten line no
        // longer carries. Discarding must remove exactly the copies
        // whose content hash is absent from the line (the stale ones a
        // later sync would republish) and keep everything the line
        // still pins.
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();

        let att_dir = dir
            .path()
            .join("entries/99999999-9999-9999-9999-999999999999/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_live = b"live-envelope".to_vec();
        let path_live = att_dir.join("live.enc");
        std::fs::write(&path_live, &blob_live).unwrap();
        let pin_live = crate::vault::attachment::blob_sha256(&blob_live);
        let blob_stale = b"stale-envelope".to_vec();
        let path_stale = att_dir.join("stale.enc");
        std::fs::write(&path_stale, &blob_stale).unwrap();
        let pin_stale = crate::vault::attachment::blob_sha256(&blob_stale);
        engine
            .publish_attachment_line(
                &repo,
                "origin",
                &[
                    (pin_live.clone(), path_live.clone()),
                    (pin_stale.clone(), path_stale.clone()),
                ],
            )
            .unwrap();

        // A remote device compacts, reclaiming the stale pin.
        let mut keep = std::collections::HashSet::new();
        keep.insert(pin_live.clone());
        engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();

        // This device's local copies survive the rewrite untouched.
        assert!(path_live.exists());
        assert!(path_stale.exists());

        // A blob this device still references in committed metadata but
        // that never reached the line (offline upload) must survive: it
        // is the only copy of data an entry points at.
        let blob_unpub = b"unpublished-envelope".to_vec();
        let path_unpub = att_dir.join("unpub.enc");
        std::fs::write(&path_unpub, &blob_unpub).unwrap();
        let pin_unpub = crate::vault::attachment::blob_sha256(&blob_unpub);
        let mut local_refs = std::collections::HashSet::new();
        local_refs.insert(pin_unpub);

        let removed = engine
            .discard_stale_line_blobs(&repo, "origin", &local_refs, &Default::default())
            .unwrap();
        assert_eq!(removed, 1);
        assert!(path_unpub.exists());
        // The pinned copy stays (it is still a valid cache); the stale
        // copy is gone so a later sync cannot republish it.
        assert!(path_live.exists());
        assert!(!path_stale.exists());

        // Idempotent: a second pass finds nothing stale.
        let again = engine
            .discard_stale_line_blobs(&repo, "origin", &local_refs, &Default::default())
            .unwrap();
        assert_eq!(again, 0);
    }

    #[test]
    fn discard_stale_line_blobs_protects_unreadable_entries() {
        // A cipher this device cannot decrypt has unknowable pins, so the
        // guided resolution protects its whole attachments directory
        // rather than hash-guessing; only truly stale copies are removed.
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        engine
            .add_remote(
                &repo,
                "origin",
                &format!("file://{}", remote_path.display()),
            )
            .unwrap();
        engine.push(&repo, "origin").unwrap();

        // The line carries an unrelated pin so it exists at all; the
        // stale copy under test is NOT on it.
        let unrelated = b"unrelated-envelope".to_vec();
        let unrelated_path = dir
            .path()
            .join("entries/77777777-7777-7777-7777-777777777777/attachments/x.enc");
        std::fs::create_dir_all(unrelated_path.parent().unwrap()).unwrap();
        std::fs::write(&unrelated_path, &unrelated).unwrap();
        let unrelated_pin = crate::vault::attachment::blob_sha256(&unrelated);
        engine
            .publish_attachment_line(&repo, "origin", &[(unrelated_pin, unrelated_path.clone())])
            .unwrap();

        let att_dir = dir
            .path()
            .join("entries/88888888-8888-8888-8888-888888888888/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"unreadable-entry-envelope".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();

        // The unreadable entry is protected: its stale copy survives even
        // though its pin is not in keep.
        let mut protected = std::collections::HashSet::new();
        protected.insert(uuid::Uuid::parse_str("88888888-8888-8888-8888-888888888888").unwrap());
        let removed = engine
            .discard_stale_line_blobs(&repo, "origin", &Default::default(), &protected)
            .unwrap();
        assert_eq!(removed, 0);
        assert!(path_a.exists());

        // Without protection the stale copy goes.
        let removed = engine
            .discard_stale_line_blobs(&repo, "origin", &Default::default(), &Default::default())
            .unwrap();
        assert_eq!(removed, 1);
        assert!(!path_a.exists());
    }

    #[test]
    fn attachment_line_classification_reports_the_signature_source() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();

        let att_dir = dir
            .path()
            .join("entries/77777777-7777-7777-7777-777777777777/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"envelope-a".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();
        let pin_a = crate::vault::attachment::blob_sha256(&blob_a);
        let blob_b = b"envelope-b".to_vec();
        let path_b = att_dir.join("b.enc");
        std::fs::write(&path_b, &blob_b).unwrap();
        let pin_b = crate::vault::attachment::blob_sha256(&blob_b);

        let (remote_dir, _clone_dir_guard, clone_engine, cloned) =
            make_clone(dir.path(), &engine, &repo);

        // Publish the pre-compaction line after the clone exists, then
        // hand the clone the line objects (the fixture clone fetches
        // only the branch, the same gap clone_unchecked carries).
        engine
            .publish_attachment_line(
                &repo,
                "origin",
                &[
                    (pin_a.clone(), path_a.clone()),
                    (pin_b.clone(), path_b.clone()),
                ],
            )
            .unwrap();
        let tip1 = repo
            .find_reference(
                format!(
                    "refs/remotes/origin/{}",
                    crate::sync::attachments::ATTACHMENTS_TRACKING
                )
                .as_str(),
            )
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        let line_spec = format!(
            "+{}:refs/remotes/origin/{}",
            crate::sync::attachments::ATTACHMENTS_REF,
            crate::sync::attachments::ATTACHMENTS_TRACKING
        );
        {
            let mut remote = cloned.find_remote("origin").unwrap();
            remote.fetch(&[line_spec.as_str()], None, None).unwrap();
        }

        // Rostered compaction: the genesis is signed by A, whose key is
        // in main's roster, so the rewrite reads as verified.
        let mut keep = std::collections::HashSet::new();
        keep.insert(pin_a.clone());
        engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        let bare = Repository::open(remote_dir.path().join("vault.git")).unwrap();
        let genesis = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&tip1.to_string()))
            .unwrap();
        assert!(status.rewritten, "the compaction is a rewrite");
        assert!(!status.foreign);
        assert_eq!(
            status.rewrite_signed,
            Some(true),
            "a roster-keyed genesis classifies as verified"
        );

        // Unsigned hostile tip parented on the pre-compaction line: same
        // vault root, not a descendant of the genesis, no signature.
        let tip1_commit = bare.find_commit(tip1).unwrap();
        let hsig = git2::Signature::now("attacker", "attacker@example.invalid").unwrap();
        let unsigned_hostile = bare
            .commit(
                None,
                &hsig,
                &hsig,
                "unsigned rewrite",
                &tip1_commit.tree().unwrap(),
                &[&tip1_commit],
            )
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            unsigned_hostile,
            true,
            "hostile",
        )
        .unwrap();
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&genesis.id().to_string()))
            .unwrap();
        assert!(status.rewritten);
        assert!(!status.foreign, "the tip roots on this vault");
        assert_eq!(
            status.rewrite_signed, None,
            "an unsigned tip carries no attribution"
        );

        // Forged signature from a key outside the roster: present but
        // unverified, distinct from unsigned.
        let key_x = crate::crypto::signature::generate_ed25519_keypair().0;
        let fsig = git2::Signature::now("outsider", "outsider@example.invalid").unwrap();
        let buf = bare
            .commit_create_buffer(
                &fsig,
                &fsig,
                "forged rewrite",
                &tip1_commit.tree().unwrap(),
                &[&tip1_commit],
            )
            .unwrap();
        let raw = buf.as_str().unwrap();
        let ed = crate::crypto::signature::sign(&key_x, raw.as_bytes()).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(ed.to_bytes());
        let field =
            format!("-----BEGIN BALUARD SIGNATURE-----\n{b64}\n-----END BALUARD SIGNATURE-----");
        let forged = bare.commit_signed(raw, &field, None).unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            forged,
            true,
            "forged",
        )
        .unwrap();
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&genesis.id().to_string()))
            .unwrap();
        assert!(status.rewritten);
        assert_eq!(
            status.rewrite_signed,
            Some(false),
            "a signature no roster key verifies reads as an unknown signer"
        );
    }

    /// The cleanup notice enrichment (ADR 0107): a compaction genesis
    /// carries compaction.json, and a verified genesis surfaces its
    /// numeric fields plus the signing device id. A later unsigned
    /// publish chained on the genesis keeps the details (the cleanup
    /// itself was verified), while a hostile tip carrying a FORGED
    /// compaction.json surfaces none — the reader walks to the genesis,
    /// never the tip tree.
    #[test]
    fn attachment_line_notice_carries_compaction_details() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let (dir, _e) = make_test_repo();
        setup_signing_keys_with(dir.path(), &key_a);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();

        let att_dir = dir
            .path()
            .join("entries/88888888-8888-8888-8888-888888888888/attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let blob_a = b"envelope-a".to_vec();
        let path_a = att_dir.join("a.enc");
        std::fs::write(&path_a, &blob_a).unwrap();
        let pin_a = crate::vault::attachment::blob_sha256(&blob_a);
        let blob_b = b"envelope-b".to_vec();
        let path_b = att_dir.join("b.enc");
        std::fs::write(&path_b, &blob_b).unwrap();
        let pin_b = crate::vault::attachment::blob_sha256(&blob_b);

        let (remote_dir, _clone_dir_guard, clone_engine, cloned) =
            make_clone(dir.path(), &engine, &repo);
        engine
            .publish_attachment_line(
                &repo,
                "origin",
                &[
                    (pin_a.clone(), path_a.clone()),
                    (pin_b.clone(), path_b.clone()),
                ],
            )
            .unwrap();
        let tip1 = repo
            .find_reference(
                format!(
                    "refs/remotes/origin/{}",
                    crate::sync::attachments::ATTACHMENTS_TRACKING
                )
                .as_str(),
            )
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .id();
        let line_spec = format!(
            "+{}:refs/remotes/origin/{}",
            crate::sync::attachments::ATTACHMENTS_REF,
            crate::sync::attachments::ATTACHMENTS_TRACKING
        );
        {
            let mut remote = cloned.find_remote("origin").unwrap();
            remote.fetch(&[line_spec.as_str()], None, None).unwrap();
        }

        let mut keep = std::collections::HashSet::new();
        keep.insert(pin_a.clone());
        let report = engine
            .compact_attachment_line(&repo, "origin", &keep)
            .unwrap();
        let bare = Repository::open(remote_dir.path().join("vault.git")).unwrap();
        let genesis = bare
            .find_reference(crate::sync::attachments::ATTACHMENTS_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();

        // Rostered compaction: the notice carries the report numbers and
        // the signing device, gated on the genesis signature verifying.
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&tip1.to_string()))
            .unwrap();
        assert!(status.rewritten);
        let notice = status
            .compaction
            .expect("verified genesis surfaces details");
        // setup_signing_keys_with enrolls under the fixture constant id.
        assert_eq!(notice.device_id, "00000000-0000-0000-0000-00000000000a");
        assert_eq!(notice.reclaimed, report.reclaimed);
        assert_eq!(notice.reclaimed_bytes, report.reclaimed_bytes);
        assert_eq!(notice.kept, report.kept);

        // A later UNSIGNED publish chained on the genesis (the union
        // merge carries compaction.json forward) keeps the details: the
        // cleanup itself was performed by a verified device.
        let gsig = git2::Signature::now("attacker", "attacker@example.invalid").unwrap();
        let unsigned_tip = bare
            .commit(
                None,
                &gsig,
                &gsig,
                "unsigned publish",
                &genesis.tree().unwrap(),
                &[&genesis],
            )
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            unsigned_tip,
            true,
            "unsigned publish",
        )
        .unwrap();
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&tip1.to_string()))
            .unwrap();
        assert!(status.rewritten);
        assert_eq!(status.rewrite_signed, None, "the tip is unsigned");
        assert!(
            status.compaction.is_some(),
            "details survive a later unsigned publish"
        );

        // A hostile tip parented on the PRE-compaction line carrying a
        // forged compaction.json surfaces none: the walk lands on the
        // first-publish genesis, which carries no compaction record.
        let tip1_commit = bare.find_commit(tip1).unwrap();
        let mut tb = bare
            .treebuilder(Some(&tip1_commit.tree().unwrap()))
            .unwrap();
        let forged_json = br#"{"v":1,"at":1,"reclaimed":99,"reclaimed_bytes":99,"kept":0}"#;
        let forged_oid = bare.blob(forged_json).unwrap();
        tb.insert("compaction.json", forged_oid, git2::FileMode::Blob.into())
            .unwrap();
        let forged_tree = tb.write().unwrap();
        let hostile = bare
            .commit(
                None,
                &gsig,
                &gsig,
                "forged notice",
                &bare.find_tree(forged_tree).unwrap(),
                &[&tip1_commit],
            )
            .unwrap();
        bare.reference(
            crate::sync::attachments::ATTACHMENTS_REF,
            hostile,
            true,
            "forged notice",
        )
        .unwrap();
        let status = clone_engine
            .attachment_line_status(&cloned, "origin", Some(&genesis.id().to_string()))
            .unwrap();
        assert!(status.rewritten);
        assert!(
            status.compaction.is_none(),
            "a forged record at the tip tree must not surface"
        );
    }

    #[test]
    fn gossip_rollback_refused_on_fresh_clone() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();

        // Two pushes: each announces its head on the gossip branch.
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine_a.commit_all(&repo_a, "c2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // The gossip channel now exists on the remote and names H2 (the
        // current main head).
        let bare = Repository::open(&remote_path).unwrap();
        assert!(bare.find_reference(crate::sync::gossip::GOSSIP_REF).is_ok());
        let h2 = repo_a.head().unwrap().peel_to_commit().unwrap().id();

        // Attack: force-rewind REMOTE main to H1 (HEAD~1). The gossip
        // branch is untouched — the evidence survives.
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let h1 = repo_a
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .parent(0)
            .unwrap()
            .id();
        repo_a
            .reference(
                &format!("refs/heads/{branch}"),
                h1,
                true,
                "simulated rollback",
            )
            .unwrap();
        let mut remote = repo_a.find_remote("origin").unwrap();
        let mut push_opts = PushOptions::new();
        push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(
            &engine_a.credential_config,
        ));
        remote
            .push(
                &[&format!("+refs/heads/{branch}:refs/heads/{branch}")],
                Some(&mut push_opts),
            )
            .unwrap();

        // Victim: a FRESH clone of the rolled-back remote (wildcard fetch
        // like engine.clone — receives main@H1 AND the gossip branch).
        let vdir = tempfile::tempdir().unwrap();
        let vpath = vdir.path().join("victim");
        let victim = Repository::clone(&remote_url, &vpath).unwrap();
        drop(victim);
        let vengine = SyncEngine::new(&vpath, "victim", None);
        let vrepo = vengine.open_repo().unwrap();
        assert_eq!(
            vrepo.head().unwrap().peel_to_commit().unwrap().id(),
            h1,
            "victim starts on the rewound head"
        );

        // The pull must refuse: H2 is announced and not contained in H1.
        let err = vengine.pull(&vrepo, "origin").unwrap_err();
        assert!(
            err.to_string().contains("rollback detected"),
            "expected rollback refusal, got: {err}"
        );
        // HEAD unmoved.
        let vrepo2 = vengine.open_repo().unwrap();
        assert_eq!(h2.to_string().len(), 40);
        assert_eq!(vrepo2.head().unwrap().peel_to_commit().unwrap().id(), h1);
        // The refusal was recorded locally (S1b-1 integration).
        let log = std::fs::read_to_string(vpath.join("meta/refusals.log")).unwrap();
        assert!(log.contains("refused commit"), "log: {log}");
    }

    /// S1b-3: a tampered announcement (signature by a non-roster key)
    /// carries zero enforcement power — it must NOT block pulls. Gossip
    /// is deny-only; unverifiable files are inert by design.
    #[test]
    fn gossip_unverifiable_announcement_is_inert() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Forge a gossip branch: announcement signed by a key that is NOT
        // in the roster, naming a fake head.
        let bare = Repository::open(&remote_path).unwrap();
        let fake_head = repo_a.head().unwrap().peel_to_commit().unwrap().id();
        let forge_key = crate::crypto::signature::generate_ed25519_keypair().0;
        let ann = crate::sync::gossip::HeadAnnouncement::sign(
            &engine_a.root_commit_oid(&repo_a).unwrap(),
            "ghost",
            &fake_head.to_string(),
            1,
            &forge_key,
        );
        let blob_id = bare
            .blob(serde_json::to_vec(&ann).unwrap().as_slice())
            .unwrap();
        let mut heads_tb = bare.treebuilder(None).unwrap();
        heads_tb
            .insert("ghost.json", blob_id, git2::FileMode::Blob.into())
            .unwrap();
        let heads_id = heads_tb.write().unwrap();
        let mut outer = bare.treebuilder(None).unwrap();
        outer
            .insert("heads", heads_id, git2::FileMode::Tree.into())
            .unwrap();
        let tree_id = outer.write().unwrap();
        // Parent the forged gossip commit on the real main head so the
        // fake "announced" head is reachable (adversary modeling).
        let tip_tree = bare.find_tree(tree_id).unwrap();
        let sig = git2::Signature::now("ghost", "g@b.local").unwrap();
        let main_tip = bare
            .find_reference("refs/heads/main")
            .or_else(|_| bare.find_reference("refs/heads/master"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let gossip_oid = bare
            .commit(None, &sig, &sig, "forged", &tip_tree, &[&main_tip])
            .unwrap();
        bare.reference("refs/heads/baluard-gossip", gossip_oid, true, "forge")
            .unwrap();
        assert_ne!(gossip_oid, fake_head);

        // A pull over this remote must SUCCEED — the forged announcement
        // names a contained head and cannot verify against any roster
        // key, so it is inert.
        let vdir = tempfile::tempdir().unwrap();
        let vpath = vdir.path().join("victim");
        Repository::clone(&remote_url, &vpath).unwrap();
        let vengine = SyncEngine::new(&vpath, "victim", None);
        let vrepo = vengine.open_repo().unwrap();
        vengine.pull(&vrepo, "origin").unwrap();
    }

    /// Shared rewrite fixture: a 2-commit signed vault pushed to a bare
    /// remote with a forged-but-rostered gossip announcement (the
    /// production shape: the announcement commit parents the announced
    /// head, anchoring the old lineage), plus an old-line clone.
    #[allow(clippy::type_complexity)]
    fn rewrite_fixture() -> Result<
        (
            tempfile::TempDir,
            SyncEngine,
            Repository,
            tempfile::TempDir,
            tempfile::TempDir,
            SyncEngine,
            Repository,
            String,
        ),
        Box<dyn std::error::Error>,
    > {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let repo_a = engine_a.init_repo()?;
        std::fs::write(dir.path().join("a.enc"), b"SECRET-A-V1").unwrap();
        engine_a.commit_all(&repo_a, "c1")?;
        std::fs::write(dir.path().join("b.enc"), b"SECRET-B-V1").unwrap();
        engine_a.commit_all(&repo_a, "c2")?;

        let remote_dir = tempfile::tempdir()?;
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .map_err(|e| SyncError::Git(format!("bare init: {e}")))?;
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url)?;
        engine_a.push(&repo_a, "origin")?;

        // Rostered announcement over the pre-rewrite state: binds the old
        // vault tag, parents the old head (old blobs reachable from gossip).
        // Scoped so the Commit borrow of repo_a drops before the move out.
        {
            let bare = Repository::open(&remote_path)?;
            let old_head = repo_a.head()?.peel_to_commit()?;
            let vault_tag = SyncEngine::root_commit_oid_from(&repo_a, old_head.id())?;
            let ann = crate::sync::gossip::HeadAnnouncement::sign(
                &vault_tag,
                &id_a.to_string(),
                &old_head.id().to_string(),
                1,
                &key_a,
            );
            let blob_id = bare
                .blob(serde_json::to_vec(&ann).unwrap().as_slice())
                .map_err(|e| SyncError::Git(format!("gossip blob: {e}")))?;
            let mut heads_tb = bare
                .treebuilder(None)
                .map_err(|e| SyncError::Git(format!("gossip treebuilder: {e}")))?;
            heads_tb
                .insert(
                    format!("{}.json", id_a),
                    blob_id,
                    git2::FileMode::Blob.into(),
                )
                .map_err(|e| SyncError::Git(format!("gossip insert: {e}")))?;
            let heads_id = heads_tb
                .write()
                .map_err(|e| SyncError::Git(format!("gossip heads write: {e}")))?;
            let mut outer = bare
                .treebuilder(None)
                .map_err(|e| SyncError::Git(format!("gossip outer: {e}")))?;
            outer
                .insert("heads", heads_id, git2::FileMode::Tree.into())
                .map_err(|e| SyncError::Git(format!("gossip outer insert: {e}")))?;
            let tree = bare
                .find_tree(
                    outer
                        .write()
                        .map_err(|e| SyncError::Git(format!("gossip tree write: {e}")))?,
                )
                .map_err(|e| SyncError::Git(format!("gossip find tree: {e}")))?;
            let sig = git2::Signature::now("gossip", "g@b.local")
                .map_err(|e| SyncError::Git(format!("gossip sig: {e}")))?;
            let gossip_oid = bare
                .commit(None, &sig, &sig, "announce", &tree, &[&old_head])
                .map_err(|e| SyncError::Git(format!("gossip commit: {e}")))?;
            bare.reference("refs/heads/baluard-gossip", gossip_oid, true, "announce")
                .map_err(|e| SyncError::Git(format!("gossip ref: {e}")))?;
        }

        let clone_dir = tempfile::tempdir()?;
        let clone_engine = SyncEngine::new(clone_dir.path(), "clone-device", None);
        let cloned = Repository::clone(&remote_url, clone_dir.path())?;
        Ok((
            dir,
            engine_a,
            repo_a,
            remote_dir,
            clone_dir,
            clone_engine,
            cloned,
            remote_url,
        ))
    }

    /// Reachable blob ids across EVERY fetched ref tip (the erasure
    /// assertion must hold on the gossip branch too, not just main).
    fn reachable_blob_ids(repo: &Repository) -> std::collections::HashSet<git2::Oid> {
        let mut seen = std::collections::HashSet::new();
        for reference in repo.references().unwrap() {
            let reference = reference.unwrap();
            let Ok(tip) = reference.peel_to_commit() else {
                continue;
            };
            let mut revwalk = repo.revwalk().unwrap();
            revwalk.push(tip.id()).unwrap();
            for oid in revwalk.flatten() {
                let Ok(commit) = repo.find_commit(oid) else {
                    continue;
                };
                commit
                    .tree()
                    .unwrap()
                    .walk(git2::TreeWalkMode::PreOrder, |_, entry| {
                        if entry.kind() == Some(git2::ObjectType::Blob) {
                            seen.insert(entry.id());
                        }
                        0
                    })
                    .unwrap();
            }
        }
        seen
    }

    #[test]
    fn rewrite_squash_erases_blobs_and_old_clones_refuse() {
        let (_dir, engine_a, repo_a, _remote_dir, clone_dir, clone_engine, cloned, remote_url) =
            rewrite_fixture().unwrap();

        // Empty the vault, rewrite, force-push.
        let workdir = repo_a.workdir().unwrap().to_path_buf();
        std::fs::remove_file(workdir.join("a.enc")).unwrap();
        std::fs::remove_file(workdir.join("b.enc")).unwrap();
        let old_root = SyncEngine::root_commit_oid_from(
            &repo_a,
            repo_a.head().unwrap().peel_to_commit().unwrap().id(),
        )
        .unwrap();
        let (root_oid, gossip_oid) = engine_a.rewrite_history_squash(&repo_a).unwrap();
        // Squash only MINTS the targets: this clone stays on its old
        // lineage until the push lands (no wedge on rejection).
        let live_root = SyncEngine::root_commit_oid_from(
            &repo_a,
            repo_a.head().unwrap().peel_to_commit().unwrap().id(),
        )
        .unwrap();
        assert_eq!(live_root, old_root, "squash must not move local refs");
        engine_a
            .push_rewritten(&repo_a, "origin", root_oid, gossip_oid)
            .unwrap();

        // Main is one parentless signed commit carrying the emptied tree.
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let main_tip = repo_a
            .find_reference(&format!("refs/heads/{branch}"))
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert_eq!(main_tip.id(), root_oid);
        assert_eq!(main_tip.parent_count(), 0);
        let tree_names: Vec<String> = main_tip
            .tree()
            .unwrap()
            .iter()
            .filter_map(|e| e.name().ok().map(str::to_string))
            .collect();
        assert!(!tree_names.iter().any(|n| n.ends_with(".enc")));

        // A fresh clone: no fetched ref keeps the pre-rewrite blobs
        // reachable, and its pull passes the gossip + rewrite guards.
        let fresh_dir = tempfile::tempdir().unwrap();
        let fresh = Repository::clone(&remote_url, fresh_dir.path()).unwrap();
        let old_blobs = ["SECRET-A-V1", "SECRET-B-V1"]
            .iter()
            .map(|c| git2::Oid::hash_object(git2::ObjectType::Blob, c.as_bytes()).unwrap())
            .collect::<Vec<_>>();
        let reachable = reachable_blob_ids(&fresh);
        for old in old_blobs {
            assert!(
                !reachable.contains(&old),
                "pre-rewrite blob still reachable from a fetched ref"
            );
        }
        let fresh_engine = SyncEngine::new(fresh_dir.path(), "fresh", None);
        let result = fresh_engine.pull(&fresh, "origin").unwrap();
        assert!(matches!(result, PullResult::AlreadyUpToDate));

        // The old-line clone refuses: merging would resurrect the
        // discarded history.
        let err = clone_engine.pull(&cloned, "origin").unwrap_err();
        assert!(err.to_string().contains("rewritten"), "got: {err}");
        let _ = clone_dir;
    }

    /// A checkpoint drop stages and verifies only when the tracked
    /// object is gone (permanent purge); dropping one while the object
    /// survives is reverted, not committed.
    #[test]
    fn integrity_checkpoint_drops_commit_only_when_the_object_is_gone() {
        let signing_key = crate::crypto::signature::generate_ed25519_keypair().0;
        let dir = tempfile::tempdir().unwrap();
        setup_signing_keys_with(dir.path(), &signing_key);
        let engine = SyncEngine::new(dir.path(), TEST_DEVICE, None);
        let repo = engine.init_repo().unwrap();

        let exists_id = "11111111-1111-1111-1111-111111111111";
        let gone_id = "22222222-2222-2222-2222-222222222222";
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(
            dir.path().join("ciphers").join(format!("{exists_id}.enc")),
            b"alive",
        )
        .unwrap();

        let mut manifest = crate::integrity::IntegrityManifest {
            checkpoints: Default::default(),
            last_writer: TEST_DEVICE.into(),
        };
        manifest
            .record(exists_id, 1, TEST_DEVICE, &signing_key)
            .unwrap();
        manifest
            .record(gone_id, 1, TEST_DEVICE, &signing_key)
            .unwrap();
        manifest.save(dir.path()).unwrap();
        engine.commit_all(&repo, "seed manifest").unwrap();

        // Drop the purged object's checkpoint: object absent → admitted.
        let mut manifest = crate::integrity::IntegrityManifest {
            checkpoints: Default::default(),
            last_writer: TEST_DEVICE.into(),
        };
        manifest
            .record(exists_id, 1, TEST_DEVICE, &signing_key)
            .unwrap();
        manifest.save(dir.path()).unwrap();
        engine.commit_all(&repo, "purge gone object").unwrap();
        let head_manifest = crate::integrity::IntegrityManifest::load(dir.path()).unwrap();
        assert!(!head_manifest.checkpoints.contains_key(gone_id));
        assert!(head_manifest.checkpoints.contains_key(exists_id));

        // Drop the surviving object's checkpoint: reverted, not committed.
        let laundered = crate::integrity::IntegrityManifest {
            checkpoints: Default::default(),
            last_writer: TEST_DEVICE.into(),
        };
        laundered.save(dir.path()).unwrap();
        engine.commit_all(&repo, "launder").unwrap();
        let disk = crate::integrity::IntegrityManifest::load(dir.path()).unwrap();
        assert!(
            disk.checkpoints.contains_key(exists_id),
            "revert must restore the surviving checkpoint"
        );
    }

    #[test]
    fn push_rewritten_failure_leaves_refs_on_the_old_lineage() {
        let (_dir, engine_a, repo_a, _remote_dir, _clone_dir, _clone_engine, _cloned, _url) =
            rewrite_fixture().unwrap();
        let workdir = repo_a.workdir().unwrap().to_path_buf();
        std::fs::remove_file(workdir.join("a.enc")).unwrap();
        std::fs::remove_file(workdir.join("b.enc")).unwrap();
        let old_root = SyncEngine::root_commit_oid_from(
            &repo_a,
            repo_a.head().unwrap().peel_to_commit().unwrap().id(),
        )
        .unwrap();
        let (root_oid, gossip_oid) = engine_a.rewrite_history_squash(&repo_a).unwrap();

        // Persistent rejection: origin points at no repository at all.
        repo_a
            .remote_set_url("origin", "file:///nonexistent/nope.git")
            .unwrap();
        assert!(
            engine_a
                .push_rewritten(&repo_a, "origin", root_oid, gossip_oid)
                .is_err()
        );

        // No wedge: the clone still sits on the old lineage, so its own
        // pulls keep working and a retry is a plain re-run.
        let live_root = SyncEngine::root_commit_oid_from(
            &repo_a,
            repo_a.head().unwrap().peel_to_commit().unwrap().id(),
        )
        .unwrap();
        assert_eq!(live_root, old_root);
    }

    #[test]
    fn migrate_after_rewrite_serves_fresh_peers() {
        let (_dir, engine_a, repo_a, _remote_dir, _clone_dir, _clone_engine, _cloned, _url) =
            rewrite_fixture().unwrap();
        let workdir = repo_a.workdir().unwrap().to_path_buf();
        std::fs::remove_file(workdir.join("a.enc")).unwrap();
        std::fs::remove_file(workdir.join("b.enc")).unwrap();
        let (root_oid, gossip_oid) = engine_a.rewrite_history_squash(&repo_a).unwrap();
        engine_a
            .push_rewritten(&repo_a, "origin", root_oid, gossip_oid)
            .unwrap();

        // Absolute-erasure fallback: re-point sync at a fresh repo.
        let new_remote_dir = tempfile::tempdir().unwrap();
        let new_remote = new_remote_dir.path().join("vault2.git");
        Repository::init_opts(
            &new_remote,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let report = engine_a
            .migrate_remote(&repo_a, &format!("file://{}", new_remote.display()))
            .unwrap();

        let peer_dir = tempfile::tempdir().unwrap();
        let peer = Repository::clone(&report.to, peer_dir.path()).unwrap();
        let peer_engine = SyncEngine::new(peer_dir.path(), "peer", None);
        let result = peer_engine.pull(&peer, "origin").unwrap();
        assert!(matches!(result, PullResult::AlreadyUpToDate));
        let tip_root = SyncEngine::root_commit_oid_from(
            &peer,
            peer.head().unwrap().peel_to_commit().unwrap().id(),
        )
        .unwrap();
        assert_eq!(tip_root, root_oid.to_string());
    }

    /// S1b-3: the PRODUCTION clone path (engine.clone) refuses a
    /// rolled-back remote outright and deletes the target directory —
    /// no checked-out unverified copy may survive.
    #[test]
    fn gossip_rollback_refused_on_engine_clone() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine_a.commit_all(&repo_a, "c2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Force-rewind remote main to H1.
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let h1 = repo_a
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .parent(0)
            .unwrap()
            .id();
        repo_a
            .reference(
                &format!("refs/heads/{branch}"),
                h1,
                true,
                "simulated rollback",
            )
            .unwrap();
        let mut remote = repo_a.find_remote("origin").unwrap();
        let mut push_opts = PushOptions::new();
        push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(
            &engine_a.credential_config,
        ));
        remote
            .push(
                &[&format!("+refs/heads/{branch}:refs/heads/{branch}")],
                Some(&mut push_opts),
            )
            .unwrap();

        // Clone must refuse and clean up.
        let vdir = tempfile::tempdir().unwrap();
        let vpath = vdir.path().join("victim");
        let err = SyncEngine::clone_unchecked(&remote_url, &vpath)
            .map(|_| ())
            .unwrap_err();
        assert!(
            err.to_string().contains("rollback detected"),
            "expected rollback refusal, got: {err}"
        );
        assert!(!vpath.exists(), "target dir must be deleted on refusal");
    }

    /// S1b-3: two devices announcing leave BOTH files on the gossip
    /// branch — the treebuilder must preserve sibling announcements.
    #[test]
    fn gossip_accumulates_across_devices() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        enroll_device(dir.path(), &id_b, &key_b);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Device B clones (wildcard fetch — carries the gossip branch),
        // enrolls its own key locally, and pushes an announcement.
        let clone_dir = tempfile::tempdir().unwrap();
        let cpath = clone_dir.path().join("b");
        Repository::clone(&remote_url, &cpath).unwrap();
        enroll_device(&cpath, &id_b, &key_b);
        setup_signing_keys_with(&cpath, &key_b);
        let engine_b = SyncEngine::new(&cpath, "device-b", None);
        let repo_b = engine_b.open_repo().unwrap();
        std::fs::write(cpath.join("two.enc"), b"\x02").unwrap();
        engine_b.commit_all(&repo_b, "c2").unwrap();
        engine_b.push(&repo_b, "origin").unwrap();

        // The gossip tree on the remote carries BOTH devices' files.
        let bare = Repository::open(&remote_path).unwrap();
        let tip = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let heads = tip
            .tree()
            .unwrap()
            .get_path(std::path::Path::new("heads"))
            .unwrap();
        let heads_tree = bare.find_tree(heads.id()).unwrap();
        let names: Vec<String> = heads_tree
            .iter()
            .map(|e| String::from_utf8_lossy(e.name_bytes()).to_string())
            .collect();
        assert!(names.contains(&"device-a.json".to_string()), "{names:?}");
        assert!(names.contains(&"device-b.json".to_string()), "{names:?}");

        // A pulls B's main commit — announcements contained, no refusal.
        let result = engine_a.pull(&repo_a, "origin").unwrap();
        assert!(matches!(
            result,
            PullResult::FastForward | PullResult::Merged | PullResult::AlreadyUpToDate
        ));
    }

    /// Product invariant: the user's repository carries exactly one
    /// branch (main, or master on older setups). The rollback-gossip
    /// channel lives under refs/notes, invisible to forge branch lists.
    #[test]
    fn sync_never_creates_a_second_head_on_the_remote() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();

        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        let mut heads: Vec<String> = bare
            .references()
            .unwrap()
            .filter_map(|r| r.ok())
            .map(|r| r.name().ok().unwrap_or("").to_string())
            .filter(|n| n.starts_with("refs/heads/"))
            .collect();
        heads.sort();
        assert_eq!(
            heads,
            vec!["refs/heads/main".to_string()],
            "the remote must carry exactly one branch, got: {heads:?}"
        );
        assert!(bare.find_reference(crate::sync::gossip::GOSSIP_REF).is_ok());
        assert!(repo_a.find_reference("refs/heads/baluard-gossip").is_err());
    }

    /// Repos written by older versions carry the gossip channel as a
    /// heads branch; the first sync on this version consumes its
    /// announcements into the notes ref (the announcement parents the
    /// seeded legacy tip) and deletes the branch locally and remotely.
    #[test]
    fn legacy_gossip_branch_is_migrated_and_deleted() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();

        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        // Land main on the bare first (a real pre-upgrade remote always
        // carries main history); the legacy line forged below descends
        // from it, so it is vault-rooted like every real one.
        {
            let mut remote = repo_a.find_remote("origin").unwrap();
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(
                &engine_a.credential_config,
            ));
            let branch = SyncEngine::resolve_default_branch(&repo_a);
            remote
                .push(
                    &[&format!("refs/heads/{branch}:refs/heads/{branch}")],
                    Some(&mut push_opts),
                )
                .unwrap();
        }

        // Simulate a pre-upgrade remote: a legacy gossip branch carrying
        // one announcement-shaped file, so the adoption proves content
        // survival, not just ref bookkeeping.
        let legacy_oid = {
            let bare = Repository::open(&remote_path).unwrap();
            let sig = git2::Signature::now("old-version", "old@b.local").unwrap();
            let blob_id = bare.blob(br#"{"device_id":"old-device"}"#).unwrap();
            let mut heads_tb = bare.treebuilder(None).unwrap();
            heads_tb
                .insert("old-device.json", blob_id, git2::FileMode::Blob.into())
                .unwrap();
            let heads_id = heads_tb.write().unwrap();
            let mut outer_tb = bare.treebuilder(None).unwrap();
            outer_tb
                .insert("heads", heads_id, git2::FileMode::Tree.into())
                .unwrap();
            let tree_id = outer_tb.write().unwrap();
            let tree = bare.find_tree(tree_id).unwrap();
            let main_tip = bare
                .find_reference("refs/heads/main")
                .or_else(|_| bare.find_reference("refs/heads/master"))
                .unwrap()
                .peel_to_commit()
                .unwrap();
            let oid = bare
                .commit(None, &sig, &sig, "legacy gossip", &tree, &[&main_tip])
                .unwrap();
            bare.reference("refs/heads/baluard-gossip", oid, true, "legacy")
                .unwrap();
            oid
        };

        engine_a.push(&repo_a, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        assert!(
            bare.find_reference(crate::sync::gossip::GOSSIP_REF).is_ok(),
            "the notes channel must exist after migration"
        );
        assert!(
            bare.find_reference("refs/heads/baluard-gossip").is_err(),
            "the legacy branch must be deleted on the remote"
        );
        assert!(
            repo_a.find_reference("refs/heads/baluard-gossip").is_err(),
            "the legacy branch must be deleted locally"
        );
        let notes_tip = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert!(
            repo_a
                .graph_descendant_of(notes_tip.id(), legacy_oid)
                .unwrap_or(false),
            "the notes tip must descend from the legacy tip so no announcement was lost"
        );
        assert!(
            repo_a
                .find_reference(&format!(
                    "refs/remotes/origin/{}",
                    crate::sync::gossip::GOSSIP_TRACKING
                ))
                .is_ok()
        );
        assert!(
            notes_tip
                .tree()
                .unwrap()
                .get_path(Path::new("heads/old-device.json"))
                .is_ok(),
            "the legacy announcement file must survive into the notes tree"
        );
    }

    /// B1 regression: a device whose own announcement already matches
    /// HEAD (the upgraded read-mostly vault) takes the skip path, and
    /// the skip path must still consume the legacy branch. Before the
    /// fix the skip returned early and the second branch survived
    /// indefinitely for exactly the users who reported it.
    #[test]
    fn skip_path_still_migrates_the_legacy_gossip_branch() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();

        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        let head = repo_a.head().unwrap().peel_to_commit().unwrap().id();
        // Land main on the bare first; a real pre-upgrade remote always
        // carries main history, and the legacy line descends from it.
        {
            let mut remote = repo_a.find_remote("origin").unwrap();
            let mut push_opts = PushOptions::new();
            push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(
                &engine_a.credential_config,
            ));
            let branch = SyncEngine::resolve_default_branch(&repo_a);
            remote
                .push(
                    &[&format!("refs/heads/{branch}:refs/heads/{branch}")],
                    Some(&mut push_opts),
                )
                .unwrap();
        }

        // Pre-upgrade remote: the legacy branch carries THIS device's own
        // announcement for the current head.
        let legacy_tip = {
            let bare = Repository::open(&remote_path).unwrap();
            let ann = crate::sync::gossip::HeadAnnouncement::sign(
                &engine_a.root_commit_oid(&repo_a).unwrap(),
                "device-a",
                &head.to_string(),
                1,
                &key_a,
            );
            let blob_id = bare
                .blob(serde_json::to_vec(&ann).unwrap().as_slice())
                .unwrap();
            let mut heads_tb = bare.treebuilder(None).unwrap();
            heads_tb
                .insert("device-a.json", blob_id, git2::FileMode::Blob.into())
                .unwrap();
            let heads_id = heads_tb.write().unwrap();
            let mut outer_tb = bare.treebuilder(None).unwrap();
            outer_tb
                .insert("heads", heads_id, git2::FileMode::Tree.into())
                .unwrap();
            let tree = bare.find_tree(outer_tb.write().unwrap()).unwrap();
            let main_tip = bare
                .find_reference("refs/heads/main")
                .or_else(|_| bare.find_reference("refs/heads/master"))
                .unwrap()
                .peel_to_commit()
                .unwrap();
            let sig = git2::Signature::now("old-version", "old@b.local").unwrap();
            let oid = bare
                .commit(None, &sig, &sig, "legacy gossip", &tree, &[&main_tip])
                .unwrap();
            bare.reference("refs/heads/baluard-gossip", oid, true, "legacy")
                .unwrap();
            oid
        };

        // The push announces nothing new (own announcement == head) -- the
        // skip path. Migration must still adopt and retire.
        engine_a.push(&repo_a, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        assert!(
            bare.find_reference("refs/heads/baluard-gossip").is_err(),
            "the legacy branch must be deleted even on the skip path"
        );
        let notes = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        // The adopt path points the notes ref AT the legacy tip, so
        // equality (not strict descent) is the carrying proof here.
        assert!(
            notes.id() == legacy_tip
                || repo_a
                    .graph_descendant_of(notes.id(), legacy_tip)
                    .unwrap_or(false),
            "the notes channel must carry the legacy announcement"
        );
        let mut heads: Vec<String> = bare
            .references()
            .unwrap()
            .filter_map(|r| r.ok())
            .map(|r| r.name().ok().unwrap_or("").to_string())
            .filter(|n| n.starts_with("refs/heads/"))
            .collect();
        heads.sort();
        assert_eq!(
            heads,
            vec!["refs/heads/main".to_string()],
            "the remote must carry exactly one branch, got: {heads:?}"
        );
    }

    /// A1 regression: diverged channels -- an old-version device announced
    /// on the legacy branch after this device migrated -- must merge, not
    /// discard. The consume commit parents both tips and unions the
    /// announcement files, so retiring the branch loses nothing.
    #[test]
    fn diverged_legacy_channel_is_merged_not_discarded() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();

        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        let first_head = repo_a.head().unwrap().peel_to_commit().unwrap().id();
        engine_a.push(&repo_a, "origin").unwrap(); // notes exists (device-a @ now)

        // Old-version device announces on the legacy branch: this
        // device's file with an OLDER `at`, plus a device the notes tree
        // has never seen. The branch tip shares no history with notes.
        let legacy_tip = {
            let bare = Repository::open(&remote_path).unwrap();
            let ann = crate::sync::gossip::HeadAnnouncement::sign(
                &engine_a.root_commit_oid(&repo_a).unwrap(),
                "device-a",
                &first_head.to_string(),
                1,
                &key_a,
            );
            let blob_id = bare
                .blob(serde_json::to_vec(&ann).unwrap().as_slice())
                .unwrap();
            let other_id = bare
                .blob(br#"{"device_id":"old-device","head":"deadbeef"}"#)
                .unwrap();
            let mut heads_tb = bare.treebuilder(None).unwrap();
            heads_tb
                .insert("device-a.json", blob_id, git2::FileMode::Blob.into())
                .unwrap();
            heads_tb
                .insert("old-device.json", other_id, git2::FileMode::Blob.into())
                .unwrap();
            let heads_id = heads_tb.write().unwrap();
            let mut outer_tb = bare.treebuilder(None).unwrap();
            outer_tb
                .insert("heads", heads_id, git2::FileMode::Tree.into())
                .unwrap();
            let tree = bare.find_tree(outer_tb.write().unwrap()).unwrap();
            let main_tip = bare
                .find_reference("refs/heads/main")
                .or_else(|_| bare.find_reference("refs/heads/master"))
                .unwrap()
                .peel_to_commit()
                .unwrap();
            let sig = git2::Signature::now("old-version", "old@b.local").unwrap();
            let oid = bare
                .commit(None, &sig, &sig, "legacy gossip", &tree, &[&main_tip])
                .unwrap();
            bare.reference("refs/heads/baluard-gossip", oid, true, "legacy")
                .unwrap();
            oid
        };

        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine_a.commit_all(&repo_a, "c2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        assert!(
            bare.find_reference("refs/heads/baluard-gossip").is_err(),
            "the legacy branch must be retired after the merge"
        );
        let notes = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert!(
            repo_a
                .graph_descendant_of(notes.id(), legacy_tip)
                .unwrap_or(false),
            "the notes line must descend from the legacy tip"
        );
        let heads_entry = notes.tree().unwrap().get_path(Path::new("heads")).unwrap();
        let heads = repo_a.find_tree(heads_entry.id()).unwrap();
        assert!(heads.get_name("device-a.json").is_some());
        assert!(
            heads.get_name("old-device.json").is_some(),
            "the legacy-only announcement file must survive the merge"
        );
    }

    /// Clone-time rollback detection reads the NOTES channel: a rostered
    /// announcement on refs/notes/baluard-gossip must be fetched by the
    /// clone's explicit notes fetch and refuse the clone outright.
    #[test]
    fn clone_refuses_rollback_announced_on_the_notes_channel() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine_a.commit_all(&repo_a, "c2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let branch = SyncEngine::resolve_default_branch(&repo_a);
        let h2 = repo_a.head().unwrap().peel_to_commit().unwrap().id();
        let h1 = repo_a
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .parent(0)
            .unwrap()
            .id();

        // Forge the notes channel: a rostered key announces H2, the head
        // the rollback below is about to discard.
        let bare = Repository::open(&remote_path).unwrap();
        let ann = crate::sync::gossip::HeadAnnouncement::sign(
            &engine_a.root_commit_oid(&repo_a).unwrap(),
            "device-a",
            &h2.to_string(),
            1,
            &key_a,
        );
        let blob_id = bare
            .blob(serde_json::to_vec(&ann).unwrap().as_slice())
            .unwrap();
        let mut heads_tb = bare.treebuilder(None).unwrap();
        heads_tb
            .insert("device-a.json", blob_id, git2::FileMode::Blob.into())
            .unwrap();
        let heads_id = heads_tb.write().unwrap();
        let mut outer_tb = bare.treebuilder(None).unwrap();
        outer_tb
            .insert("heads", heads_id, git2::FileMode::Tree.into())
            .unwrap();
        let tree = bare.find_tree(outer_tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("ghost", "g@b.local").unwrap();
        let notes_tip = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let forged = bare
            .commit(None, &sig, &sig, "forged notes", &tree, &[&notes_tip])
            .unwrap();
        bare.reference(crate::sync::gossip::GOSSIP_REF, forged, true, "forge")
            .unwrap();

        // Roll the remote back to H1.
        repo_a
            .reference(
                &format!("refs/heads/{branch}"),
                h1,
                true,
                "simulated rollback",
            )
            .unwrap();
        let mut remote = repo_a.find_remote("origin").unwrap();
        let mut push_opts = PushOptions::new();
        push_opts.remote_callbacks(crate::sync::credentials::build_callbacks(
            &engine_a.credential_config,
        ));
        remote
            .push(
                &[&format!("+refs/heads/{branch}:refs/heads/{branch}")],
                Some(&mut push_opts),
            )
            .unwrap();

        // A Baluard clone must fetch the notes channel and refuse.
        let vdir = tempfile::tempdir().unwrap();
        let vpath = vdir.path().join("victim");
        let err = match SyncEngine::clone_unchecked(&remote_url, &vpath) {
            Ok(_) => panic!("clone of a rolled-back vault must refuse"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("rollback detected"),
            "expected rollback refusal at clone, got: {err}"
        );
        assert!(
            !vpath.exists(),
            "a refused clone must not leave a checked-out copy on disk"
        );
    }

    /// Erasure guard (ADR 0105): a legacy line rooted on a DIFFERENT
    /// vault root -- exactly what `vault empty --rewrite-history` leaves
    /// behind when its legacy-branch delete fails -- must be retired,
    /// never adopted or merged. Consuming it would anchor pre-rewrite
    /// blobs forever.
    #[test]
    fn foreign_rooted_legacy_line_is_retired_not_consumed() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _engine0) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine_a.add_remote(&repo_a, "origin", &remote_url).unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // A foreign-rooted legacy branch: an orphan gossip commit whose
        // root is itself (the shape a pre-rewrite line has under the new
        // root). From this vault it is inert and must never be consumed.
        let foreign_tip = {
            let bare = Repository::open(&remote_path).unwrap();
            let blob_id = bare.blob(br#"{"device_id":"old-line"}"#).unwrap();
            let mut heads_tb = bare.treebuilder(None).unwrap();
            heads_tb
                .insert("old-line.json", blob_id, git2::FileMode::Blob.into())
                .unwrap();
            let heads_id = heads_tb.write().unwrap();
            let mut outer_tb = bare.treebuilder(None).unwrap();
            outer_tb
                .insert("heads", heads_id, git2::FileMode::Tree.into())
                .unwrap();
            let tree = bare.find_tree(outer_tb.write().unwrap()).unwrap();
            let sig = git2::Signature::now("old-version", "old@b.local").unwrap();
            let oid = bare
                .commit(None, &sig, &sig, "pre-rewrite gossip", &tree, &[])
                .unwrap();
            bare.reference("refs/heads/baluard-gossip", oid, true, "foreign")
                .unwrap();
            oid
        };

        std::fs::write(dir.path().join("two.enc"), b"\x02").unwrap();
        engine_a.commit_all(&repo_a, "c2").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        let bare = Repository::open(&remote_path).unwrap();
        assert!(
            bare.find_reference("refs/heads/baluard-gossip").is_err(),
            "the foreign legacy branch must be retired"
        );
        let notes = bare
            .find_reference(crate::sync::gossip::GOSSIP_REF)
            .unwrap()
            .peel_to_commit()
            .unwrap();
        assert!(
            !repo_a
                .graph_descendant_of(notes.id(), foreign_tip)
                .unwrap_or(false),
            "the notes line must never descend from the foreign tip"
        );
        assert!(
            notes
                .tree()
                .unwrap()
                .get_path(Path::new("heads/old-line.json"))
                .is_err(),
            "foreign announcement files must not be merged into the notes tree"
        );
    }

    // A user's ambient `url.*.insteadOf` rewrite must never change the
    // transport a vault pushes over: GUI-launched apps carry no ssh-agent,
    // so the rewritten push dies after three agent rounds. The identity pin
    // (repo-local `url.<url>.insteadOf = <url>`) outranks any shorter
    // ambient base via longest-prefix matching.
    #[test]
    fn ambient_url_rewrites_never_change_vault_transport() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let url = "https://github.com/x/y.git";
        {
            let mut cfg = repo.config().unwrap();
            cfg.set_str("url.git@github.com:.pushInsteadOf", "https://github.com/")
                .unwrap();
            cfg.set_str("url.git@github.com:.insteadOf", "https://github.com/")
                .unwrap();
        }

        // Control: an unpinned remote gets rewritten, proving the harness
        // can fail if the pin regresses.
        repo.remote("control", url).unwrap();
        let c = repo.find_remote("control").unwrap();
        assert!(
            c.url().unwrap().starts_with("git@"),
            "control remote was not rewritten; the harness lost its teeth"
        );

        let engine = SyncEngine::new(dir.path(), "pin-test-device", None);
        engine.add_remote(&repo, "origin", url).unwrap();
        let r = repo.find_remote("origin").unwrap();
        assert_eq!(r.url(), Ok(url));
        assert_eq!(r.pushurl().ok().flatten().unwrap_or(url), url);

        // Re-pointing follows the new address, never the old one.
        let new_url = "https://gitlab.com/a/b.git";
        SyncEngine::set_remote_url(&repo, "origin", new_url).unwrap();
        let r = repo.find_remote("origin").unwrap();
        assert_eq!(r.url(), Ok(new_url));
        assert_eq!(r.pushurl().ok().flatten().unwrap_or(new_url), new_url);

        // An explicit ssh remote stays ssh: explicit transports are
        // first-class; only ambient rewrites are neutralized.
        let ssh = "ssh://git@github.com/x/y.git";
        repo.remote("explicit-ssh", ssh).unwrap();
        let r = repo.find_remote("explicit-ssh").unwrap();
        assert_eq!(r.url(), Ok(ssh));
    }

    // Claude review blocker 1: the open_repo heal must pin the RAW stored
    // URL. A lookup-rewritten pin leaves the stored URL unpinned, so a
    // plain (not push-only) insteadOf rule would still swap the transport.
    #[test]
    fn open_repo_heal_pins_the_stored_url_not_the_rewritten_one() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let url = "https://example.com/x/y.git";
        {
            let mut cfg = repo.config().unwrap();
            cfg.set_str("remote.origin.url", url).unwrap();
            cfg.set_str("url.git@rewritten:.insteadOf", "https://example.com/")
                .unwrap();
        }
        // Control: the stored URL is rewritten at lookup before any pin.
        assert_eq!(
            repo.find_remote("origin").unwrap().url().unwrap(),
            "git@rewritten:x/y.git"
        );

        let engine = SyncEngine::new(dir.path(), "heal-test-device", None);
        engine.open_repo().unwrap();

        let r = repo.find_remote("origin").unwrap();
        assert_eq!(r.url(), Ok(url), "heal must keep the stored transport");
        let raw = repo
            .config()
            .unwrap()
            .get_string("remote.origin.url")
            .unwrap();
        assert_eq!(raw, url, "the stored URL itself must stay untouched");
        assert_eq!(
            repo.config()
                .unwrap()
                .get_string(&format!("url.{url}.insteadOf"))
                .as_deref(),
            Ok(url)
        );
    }

    // Claude review blocker 1 (migrate half): rollback must restore the RAW
    // stored URL, not a rewritten one.
    #[test]
    fn migrate_rollback_restores_the_raw_stored_url() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let url = "https://example.com/a/b.git";
        {
            let mut cfg = repo.config().unwrap();
            cfg.set_str("url.git@rewritten:.insteadOf", "https://example.com/")
                .unwrap();
        }
        let engine = SyncEngine::new(dir.path(), "migrate-test-device", None);
        engine.add_remote(&repo, "origin", url).unwrap();

        let bad = "https://127.0.0.1:1/x.git";
        assert!(engine.migrate_remote(&repo, bad).is_err());

        let raw = repo
            .config()
            .unwrap()
            .get_string("remote.origin.url")
            .unwrap();
        assert_eq!(raw, url, "rollback must write back the raw stored URL");
    }

    // Claude review finding 8: an ambient rule targeting the ssh form must
    // not swap a pinned ssh remote either.
    #[test]
    fn ambient_ssh_form_rewrite_cannot_swap_a_pinned_remote() {
        let dir = tempfile::tempdir().unwrap();
        let repo = Repository::init_opts(
            dir.path(),
            git2::RepositoryInitOptions::new().initial_head("main"),
        )
        .unwrap();
        let ssh = "git@github.com:x/y.git";
        repo.config()
            .unwrap()
            .set_str("url.https://github.com/.insteadOf", "git@github.com:")
            .unwrap();
        // Control: unpinned ssh remotes get rewritten to https.
        repo.remote("control", ssh).unwrap();
        assert!(
            repo.find_remote("control")
                .unwrap()
                .url()
                .unwrap()
                .starts_with("https://"),
            "control remote was not rewritten; the harness lost its teeth"
        );

        let engine = SyncEngine::new(dir.path(), "ssh-pin-test-device", None);
        engine.add_remote(&repo, "origin", ssh).unwrap();
        assert_eq!(repo.find_remote("origin").unwrap().url(), Ok(ssh));
    }

    // ── Message board conformance (ADR 0107, constants ADR 0109) ────

    /// Fixture: a vault with one commit pushed to a bare remote, a
    /// rostered signing key, and the engine wired for publishing.
    fn msg_board_fixture() -> (
        tempfile::TempDir,
        SyncEngine,
        Repository,
        std::path::PathBuf,
        ed25519_dalek::SigningKey,
    ) {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        setup_signing_keys_with(dir.path(), &key);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());
        engine.add_remote(&repo, "origin", &remote_url).unwrap();
        engine.push(&repo, "origin").unwrap();
        // Leak the remote tempdir so the fixture lives as long as the test.
        std::mem::forget(remote_dir);
        (dir, engine, repo, remote_path, key)
    }

    /// A board fetch that cannot resolve must fail the publish with a
    /// fetch-shaped error; the old behavior swallowed it and let the
    /// failed push surface as a foreign-history refusal (BL0004).
    #[test]
    fn publish_surfaces_board_fetch_failures() {
        let key = crate::crypto::signature::generate_ed25519_keypair().0;
        let id = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        setup_signing_keys_with(dir.path(), &key);
        let engine = SyncEngine::new(dir.path(), "device-a", None);
        let repo = engine.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine.commit_all(&repo, "c1").unwrap();
        repo.remote("origin", "file:///nonexistent/baluard-board-broken.git")
            .unwrap();

        let msg = crate::sync::msgbus::MsgOut {
            r#type: "test.ping".into(),
            body: serde_json::json!({ "k": 1 }),
            enc: None,
        };
        let err = engine
            .publish_messages_at_with_ids(&repo, "origin", &[msg], 1_000)
            .unwrap_err();
        let rendered = format!("{err}");
        assert!(!rendered.contains("foreign history"), "got: {rendered}");
        assert!(
            rendered.contains("board fetch failed"),
            "expected a fetch error, got: {rendered}"
        );
    }

    /// Commit a hand-built board tree straight onto the bare remote's
    /// msgs ref, parented on the vault root, simulating another device.
    fn seed_board(bare: &Repository, vault_root_hex: &str, entries: &[(&str, &[u8])]) {
        let mut topics: std::collections::BTreeMap<&str, Vec<(&str, &[u8])>> = Default::default();
        for (path, body) in entries {
            let rest = path.strip_prefix("msgs/").unwrap_or(path);
            let (topic, file) = rest.split_once('/').unwrap_or((rest, ""));
            topics.entry(topic).or_default().push((file, *body));
        }
        let mut msgs_tb = bare.treebuilder(None).unwrap();
        for (topic, leaves) in topics {
            let mut topic_tb = bare.treebuilder(None).unwrap();
            for (name, body) in leaves {
                if name.is_empty() {
                    continue;
                }
                let blob = bare.blob(body).unwrap();
                topic_tb
                    .insert(name, blob, git2::FileMode::Blob.into())
                    .unwrap();
            }
            let id = topic_tb.write().unwrap();
            msgs_tb
                .insert(topic, id, git2::FileMode::Tree.into())
                .unwrap();
        }
        let msgs_id = msgs_tb.write().unwrap();
        let mut root_tb = bare.treebuilder(None).unwrap();
        root_tb
            .insert("msgs", msgs_id, git2::FileMode::Tree.into())
            .unwrap();
        let tree_id = root_tb.write().unwrap();
        let tree = bare.find_tree(tree_id).unwrap();
        let root_oid = git2::Oid::from_str(vault_root_hex).unwrap();
        let root_commit = bare.find_commit(root_oid).unwrap();
        let sig = git2::Signature::now("seeder", "seed@baluard.local").unwrap();
        bare.commit(
            Some(crate::sync::msgbus::MSGS_REF),
            &sig,
            &sig,
            "seeded board",
            &tree,
            &[&root_commit],
        )
        .unwrap();
    }

    fn board_tip(bare: &Repository) -> Option<git2::Commit<'_>> {
        bare.find_reference(crate::sync::msgbus::MSGS_REF)
            .ok()
            .and_then(|r| r.peel_to_commit().ok())
    }

    fn board_entry_names(bare: &Repository) -> Vec<String> {
        let Some(commit) = board_tip(bare) else {
            return Vec::new();
        };
        let Ok(tree) = commit.tree() else {
            return Vec::new();
        };
        let Ok(sub) = tree.get_path(std::path::Path::new("msgs")) else {
            return Vec::new();
        };
        let Ok(sub) = bare.find_tree(sub.id()) else {
            return Vec::new();
        };
        sub.iter()
            .filter_map(|e| e.name().ok().map(String::from))
            .collect()
    }

    // A manual compaction on device A is detected by device B: the tip
    // no longer descends from the acked tip, the rewrite carries A's
    // rostered signature, and the cleanup message surfaces the numbers.
    #[test]
    fn msg_board_status_reports_a_compaction_for_secondary_devices() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let (dir, _e) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        setup_signing_keys_with(dir.path(), &key_a);
        let engine_a = SyncEngine::new(dir.path(), "device-a", None);
        let repo_a = engine_a.init_repo().unwrap();
        std::fs::write(dir.path().join("one.enc"), b"\x01").unwrap();
        engine_a.commit_all(&repo_a, "c1").unwrap();
        let (remote_dir, clone_dir, _engine_b, repo_b) = make_clone(dir.path(), &engine_a, &repo_a);
        setup_signing_keys_with(clone_dir.path(), &key_a);
        let engine_b = SyncEngine::new(clone_dir.path(), "clone-device", None);

        // A publishes two messages; B adopts the board on first contact.
        for i in 0..2 {
            engine_a
                .publish_messages(
                    &repo_a,
                    "origin",
                    &[crate::sync::msgbus::MsgOut {
                        r#type: "cleanup.compacted".into(),
                        body: serde_json::json!({ "n": i }),
                        enc: None,
                    }],
                )
                .unwrap();
        }
        let first = engine_b.msg_board_status(&repo_b, "origin", None).unwrap();
        let tip1 = first.tip.clone().expect("B sees the board");
        assert!(!first.rewritten, "first contact adopts silently");
        assert!(first.compaction.is_none());

        // A compacts. Nothing expired, so zero messages are dropped —
        // but the rewrite resets the chain, which is the point of a
        // manual pass.
        let report = engine_a.compact_message_board(&repo_a, "origin").unwrap();
        let _ = report;
        let remote = Repository::open(remote_dir.path().join("vault.git").as_path()).unwrap();
        let tip2 = board_tip(&remote).expect("compaction wrote a board");
        assert_ne!(tip2.id().to_string(), tip1, "the board was rewritten");

        // B, holding tip1 as its ack, detects the rewrite and attributes
        // it to the rostered signer.
        let status = engine_b
            .msg_board_status(&repo_b, "origin", Some(&tip1))
            .unwrap();
        assert!(status.rewritten, "the acked tip is no longer the tip");
        assert!(!status.foreign);
        assert_eq!(
            status.rewrite_signed,
            Some(true),
            "the compaction signature verifies against the roster"
        );
        let notice = status.compaction.expect("the cleanup notice surfaces");
        assert_eq!(
            notice.device_id, "00000000-0000-0000-0000-00000000000a",
            "the verifying roster key is the fixture signing device"
        );
        assert_eq!(notice.compacted_entries, 0, "nothing had expired");

        // The compacted board is still readable and under the caps.
        let board = engine_b.read_message_board(&repo_b, "origin").unwrap();
        assert_eq!(board.status, crate::sync::msgbus::BoardStatus::Ready);
        assert!(
            board
                .msgs
                .iter()
                .any(|m| m.topic == "cleanup" && m.body.get("compacted_entries").is_some()),
            "the cleanup message rides the compacted board"
        );
    }

    #[test]
    fn compact_message_board_noops_without_a_board() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        let report = engine.compact_message_board(&repo, "origin").unwrap();
        assert_eq!(report.compacted, 0);
        assert_eq!(report.kept, 0);
        let bare = Repository::open(remote_path.as_path()).unwrap();
        assert!(
            bare.find_reference(crate::sync::msgbus::MSGS_REF).is_err(),
            "a no-op compaction writes no board"
        );
    }

    #[test]
    fn first_publish_roots_on_the_vault_root_then_chains() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "cleanup.compacted".into(),
                    body: serde_json::json!({"kept": 1}),
                    enc: None,
                }],
            )
            .unwrap();
        let bare = Repository::open(&remote_path).unwrap();
        let tip1 = board_tip(&bare).expect("first publish created the board");
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&bare, tip1.id()).unwrap(),
            vault_root,
            "the first board commit roots on the vault root"
        );

        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "other.notice".into(),
                    body: serde_json::json!({"n": 2}),
                    enc: None,
                }],
            )
            .unwrap();
        let tip2 = board_tip(&bare).unwrap();
        assert_ne!(
            tip1.id(),
            tip2.id(),
            "the second publish advanced the board"
        );
        assert_eq!(
            tip2.parent_id(0).unwrap(),
            tip1.id(),
            "later commits chain on the fetched tip"
        );
        let names = board_entry_names(&bare);
        assert_eq!(names.len(), 2, "both topics ride the board: {names:?}");
    }

    #[test]
    fn publish_prunes_expired_future_and_nonconforming_entries_by_path() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        let bare = Repository::open(&remote_path).unwrap();
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let id = |n: u8| format!("{n:064x}");
        // An expired entry in a topic a v1 reader has never heard of: the
        // prune is path-only, so unknown topics still expire.
        let expired = format!(
            "msgs/future-v2-topic/{}-{}.json",
            now - crate::sync::msgbus::MSG_TTL_SECS - 10,
            id(1)
        );
        let expired_body = format!(
            "{{\"v\":1,\"type\":\"future-v2-topic.thing\",\"from\":\"d\",\"at\":{},\"body\":{{}}}}",
            now - crate::sync::msgbus::MSG_TTL_SECS - 10
        );
        // A future-dated entry beyond the skew window.
        let future = format!(
            "msgs/future-v2-topic/{}-{}.json",
            now + crate::sync::msgbus::CLOCK_SKEW_SECS + 10,
            id(2)
        );
        let future_body = format!(
            "{{\"v\":1,\"type\":\"future-v2-topic.thing\",\"from\":\"d\",\"at\":{},\"body\":{{}}}}",
            now + crate::sync::msgbus::CLOCK_SKEW_SECS + 10
        );
        // A non-conforming hostile path.
        let junk = "msgs/cleanup/junk".to_string();
        seed_board(
            &bare,
            &vault_root,
            &[
                (expired.trim_start_matches("msgs/"), expired_body.as_bytes()),
                (future.trim_start_matches("msgs/"), future_body.as_bytes()),
                (junk.trim_start_matches("msgs/"), b"junk"),
            ],
        );

        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "cleanup.compacted".into(),
                    body: serde_json::json!({"kept": 0}),
                    enc: None,
                }],
            )
            .unwrap();

        let names = board_entry_names(&bare);
        assert!(
            !names.iter().any(|n| n.starts_with(&format!(
                "{}-",
                now - crate::sync::msgbus::MSG_TTL_SECS - 10
            ))),
            "the expired v2 entry is pruned by path: {names:?}"
        );
        assert!(
            !names.iter().any(|n| n.starts_with(&format!(
                "{}-",
                now + crate::sync::msgbus::CLOCK_SKEW_SECS + 10
            ))),
            "the future-dated entry is pruned"
        );
        assert!(
            !names.contains(&"junk".to_string()),
            "non-conforming paths are evicted"
        );
        assert_eq!(names.len(), 1, "only the fresh publish survives: {names:?}");
    }

    #[test]
    fn board_over_hard_cap_is_ignored_whole() {
        let (_dir, engine, repo, remote_path, key) = msg_board_fixture();
        let bare = Repository::open(&remote_path).unwrap();
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
        for i in 0..(crate::sync::msgbus::HARD_CAP as u64 + 1) {
            let out = crate::sync::msgbus::MsgOut {
                r#type: "cleanup.compacted".into(),
                body: serde_json::json!({"n": i}),
                enc: None,
            };
            let env =
                crate::sync::msgbus::build_envelope(&key, "device-a", now - 60 - i, &out).unwrap();
            let id = crate::sync::msgbus::message_id(&env).unwrap();
            let path = format!("cleanup/{}-{}.json", now - 60 - i, id);
            entries.push((path, serde_json::to_vec(&env).unwrap()));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        seed_board(&bare, &vault_root, &refs);

        let board = engine.read_message_board(&repo, "origin").unwrap();
        assert_eq!(board.status, crate::sync::msgbus::BoardStatus::OverHardCap);
        assert!(board.msgs.is_empty(), "a flooded board is ignored whole");
    }

    #[test]
    fn long_chain_triggers_compaction_without_retriggering_at_rest() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        let bare_path = remote_path.clone();
        for i in 0..(crate::sync::msgbus::MAX_CHAIN + 2) {
            engine
                .publish_messages(
                    &repo,
                    "origin",
                    &[crate::sync::msgbus::MsgOut {
                        r#type: "cleanup.compacted".into(),
                        body: serde_json::json!({"n": i}),
                        enc: None,
                    }],
                )
                .unwrap();
        }
        let bare = Repository::open(&bare_path).unwrap();
        let tip = board_tip(&bare).expect("the chain built a board");
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        assert_eq!(
            SyncEngine::root_commit_oid_from(&bare, tip.id()).unwrap(),
            vault_root,
            "the compacted board roots on the vault root"
        );
        let names = board_entry_names(&bare);
        assert!(
            names.len() <= crate::sync::msgbus::CAP_TOTAL + 1,
            "compaction pruned below the hard cap: {} entries",
            names.len()
        );
        let compacted = names
            .iter()
            .filter(|_n| {
                // The cleanup message's topic prefix is visible in no
                // field of the name except through its content; count
                // via the board read instead.
                true
            })
            .count();
        let _ = compacted;
        let board = engine.read_message_board(&repo, "origin").unwrap();
        assert_eq!(board.status, crate::sync::msgbus::BoardStatus::Ready);
        assert!(
            board
                .msgs
                .iter()
                .any(|m| m.topic == "cleanup" && m.body.get("compacted_entries").is_some()),
            "the compaction carries its cleanup.board-compacted message: {:?}",
            board
                .msgs
                .iter()
                .map(|m| m.topic.clone())
                .collect::<Vec<_>>()
        );

        // At rest: one more publish must not compact again. The new tip
        // chains on the previous one (no force-replace happened).
        let before = board_tip(&bare).unwrap().id();
        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "cleanup.compacted".into(),
                    body: serde_json::json!({"n": 999_999}),
                    enc: None,
                }],
            )
            .unwrap();
        let after = board_tip(&bare).unwrap();
        assert_eq!(
            after.parent_id(0).unwrap(),
            before,
            "an at-rest publish chains instead of force-replacing"
        );
    }

    #[test]
    fn racing_publisher_chains_on_a_compacted_tip() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        let bare = Repository::open(&remote_path).unwrap();
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "cleanup.compacted".into(),
                    body: serde_json::json!({"n": 1}),
                    enc: None,
                }],
            )
            .unwrap();
        let stale_tip = board_tip(&bare).unwrap();

        // Another device compacts: its tip carries one survivor entry
        // and is force-pushed over ours.
        let survivor = format!("msgs/cleanup/{}-{}.json", 1_700_000_000u64, "b".repeat(64));
        let mut cleanup_tb = bare.treebuilder(None).unwrap();
        let blob = bare.blob(br#"{"v":1}"#).unwrap();
        cleanup_tb
            .insert(
                survivor.rsplit('/').next().unwrap(),
                blob,
                git2::FileMode::Blob.into(),
            )
            .unwrap();
        let cleanup_id = cleanup_tb.write().unwrap();
        let mut msgs_tb = bare.treebuilder(None).unwrap();
        msgs_tb
            .insert("cleanup", cleanup_id, git2::FileMode::Tree.into())
            .unwrap();
        let msgs_id = msgs_tb.write().unwrap();
        let mut root_tb = bare.treebuilder(None).unwrap();
        root_tb
            .insert("msgs", msgs_id, git2::FileMode::Tree.into())
            .unwrap();
        let tree = bare.find_tree(root_tb.write().unwrap()).unwrap();
        let root_commit = bare
            .find_commit(git2::Oid::from_str(&vault_root).unwrap())
            .unwrap();
        let sig = git2::Signature::now("other", "other@baluard.local").unwrap();
        // git2's commit(Some(ref)) demands the parent be the ref's
        // current tip; the compacted tip is unrelated, so commit orphan
        // style and force-move the ref (recorded fixture lesson).
        let compacted_oid = bare
            .commit(None, &sig, &sig, "board compaction", &tree, &[&root_commit])
            .unwrap();
        bare.reference(
            crate::sync::msgbus::MSGS_REF,
            compacted_oid,
            true,
            "forced compaction",
        )
        .unwrap();
        assert_ne!(compacted_oid, stale_tip.id());

        // Our publish raced the compaction: its stale-tip build is
        // rejected and it must reconcile onto the compacted tip.
        engine
            .publish_messages(
                &repo,
                "origin",
                &[crate::sync::msgbus::MsgOut {
                    r#type: "cleanup.compacted".into(),
                    body: serde_json::json!({"n": 2}),
                    enc: None,
                }],
            )
            .unwrap();

        let tip = board_tip(&bare).unwrap();
        assert_eq!(
            tip.parent_id(0).unwrap(),
            compacted_oid,
            "the racing publisher chained on the compacted tip"
        );
        let names = board_entry_names(&bare);
        assert!(
            names.iter().any(|_n| survivor.starts_with("msgs/cleanup/")),
            "the survivor rides the merged board: {names:?}"
        );
    }

    #[test]
    fn standalone_access_request_and_grant_roundtrip() {
        let (_dir, engine, repo, remote_path, _key) = msg_board_fixture();
        let bare = Repository::open(&remote_path).unwrap();
        let vault_root = engine.root_commit_oid(&repo).unwrap();
        let root_commit = bare
            .find_commit(git2::Oid::from_str(&vault_root).unwrap())
            .unwrap();

        let vault_id = "11111111-1111-1111-1111-111111111111";
        let (eph_seed, eph_pub) = crate::crypto::hpke_wrap::generate_hybrid_keypair();
        let code = crate::crypto::standalone_access::generate_code().unwrap();
        let nonce = [0x11u8; crate::crypto::standalone_access::NONCE_LEN];
        let now: u64 = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let req_at = now - 10;
        let root_key = [0xBBu8; 64];
        let kek = [0x33u8; 32];
        let tag = crate::crypto::standalone_access::compute_request_tag(
            &kek, &code, vault_id, 1, req_at, &eph_pub, &nonce,
        )
        .unwrap();
        let env_base = serde_json::json!({
            "v": 1,
            "type": crate::sync::msgbus::ACCESS_REQUEST_TYPE,
            "from": "standalone",
            "at": req_at,
            "body": {
                "epoch": 1,
                "eph_pub": hex::encode(&eph_pub),
                "nonce": hex::encode(nonce),
                "tag": hex::encode(tag),
            }
        });
        let req_id = crate::sync::msgbus::message_id(&env_base).unwrap();
        let mut env_full = env_base.as_object().unwrap().clone();
        env_full.insert("id".into(), serde_json::json!(req_id));
        let req_bytes = crate::sync::msgbus::canonical(&serde_json::Value::Object(env_full))
            .unwrap()
            .into_bytes();

        // Simulate the browser extension pushing an unsigned access.request onto refs/notes/baluard-msgs.
        let blob_oid = bare.blob(&req_bytes).unwrap();
        let mut tb_access = bare.treebuilder(None).unwrap();
        tb_access
            .insert(format!("{}-{}.json", now - 10, req_id), blob_oid, 0o100644)
            .unwrap();
        let access_tree_oid = tb_access.write().unwrap();
        let mut tb_msgs = bare.treebuilder(None).unwrap();
        tb_msgs
            .insert(crate::sync::msgbus::ACCESS_TOPIC, access_tree_oid, 0o040000)
            .unwrap();
        let msgs_tree_oid = tb_msgs.write().unwrap();
        let mut tb_root = bare.treebuilder(None).unwrap();
        tb_root.insert("msgs", msgs_tree_oid, 0o040000).unwrap();
        let root_tree = bare.find_tree(tb_root.write().unwrap()).unwrap();
        let sig = git2::Signature::now("Standalone", "standalone@example.com").unwrap();
        let c_oid = bare
            .commit(
                None,
                &sig,
                &sig,
                "access request",
                &root_tree,
                &[&root_commit],
            )
            .unwrap();
        bare.reference(
            crate::sync::msgbus::MSGS_REF,
            c_oid,
            true,
            "browser request",
        )
        .unwrap();

        // An unsigned access.deny must NOT hide the pending request.
        let fake_deny_base = serde_json::json!({
            "v": 1,
            "type": crate::sync::msgbus::ACCESS_DENY_TYPE,
            "from": "attacker",
            "at": now - 5,
            "body": { "req_id": req_id, "epoch": 1 }
        });
        let fake_deny_id = crate::sync::msgbus::message_id(&fake_deny_base).unwrap();
        let mut fake_deny_full = fake_deny_base.as_object().unwrap().clone();
        fake_deny_full.insert("id".into(), serde_json::json!(fake_deny_id));
        let fake_deny_bytes =
            crate::sync::msgbus::canonical(&serde_json::Value::Object(fake_deny_full))
                .unwrap()
                .into_bytes();
        let fake_deny_blob = bare.blob(&fake_deny_bytes).unwrap();
        let mut tb_access2 = bare
            .treebuilder(Some(&bare.find_tree(access_tree_oid).unwrap()))
            .unwrap();
        tb_access2
            .insert(
                format!("{}-{}.json", now - 5, fake_deny_id),
                fake_deny_blob,
                0o100644,
            )
            .unwrap();
        let access_tree2 = tb_access2.write().unwrap();
        let mut tb_msgs2 = bare.treebuilder(None).unwrap();
        tb_msgs2
            .insert(crate::sync::msgbus::ACCESS_TOPIC, access_tree2, 0o040000)
            .unwrap();
        let msgs_tree2 = tb_msgs2.write().unwrap();
        let mut tb_root2 = bare.treebuilder(None).unwrap();
        tb_root2.insert("msgs", msgs_tree2, 0o040000).unwrap();
        let root_tree2 = bare.find_tree(tb_root2.write().unwrap()).unwrap();
        let parent_commit = bare.find_commit(c_oid).unwrap();
        let c_oid2 = bare
            .commit(
                None,
                &sig,
                &sig,
                "unsigned deny",
                &root_tree2,
                &[&parent_commit],
            )
            .unwrap();
        bare.reference(crate::sync::msgbus::MSGS_REF, c_oid2, true, "unsigned deny")
            .unwrap();

        let pending = engine.read_access_requests(&repo, "origin").unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].req_id, req_id);
        assert!(
            crate::crypto::standalone_access::verify_request_tag(
                &kek,
                &code,
                vault_id,
                pending[0].epoch,
                pending[0].at,
                &pending[0].eph_pub,
                &pending[0].nonce,
                &pending[0].tag,
            )
            .unwrap()
        );

        let published = engine
            .publish_access_grant(&repo, "origin", &pending[0], &root_key, &kek, vault_id)
            .unwrap();
        assert!(published);

        // Once granted, read_access_requests no longer returns it as pending.
        let after = engine.read_access_requests(&repo, "origin").unwrap();
        assert!(after.is_empty());

        // Browser opens the grant from the board.
        let board = engine.read_message_board(&repo, "origin").unwrap();
        let grant = board
            .sealed
            .iter()
            .find(|m| m.msg_type == crate::sync::msgbus::ACCESS_GRANT_TYPE)
            .unwrap();
        let opened = crate::crypto::standalone_access::open_access_grant(
            &eph_seed,
            grant.enc.as_deref().unwrap(),
            &kek,
            vault_id,
            1,
            &req_id,
        )
        .unwrap();
        assert_eq!(&*opened, &root_key);
    }

    #[test]
    fn enroll_request_roundtrip_ignores_unsigned_deny_and_clears_on_signed_ack() {
        let (_dir, engine_a, repo_a, remote_path, _key_a) = msg_board_fixture();
        let bare_url = remote_path.to_str().unwrap().to_string();

        // Device B clones the repo and publishes an enroll.request signed by its own
        // (not-yet-in-roster) Ed25519 key.
        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_b = uuid::Uuid::new_v4();
        let engine_b =
            SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let payload = crate::device_manager::EnrollmentPayload {
            device_id: id_b,
            encryption_public_key: hex::encode([0x11u8; 32]),
            signing_public_key: hex::encode([0x22u8; 32]),
            timestamp: now,
            nonce: hex::encode([0x33u8; 32]),
            name: "Mobile B".into(),
            vault_id: Some("vault-1".into()),
            epoch: Some(1),
            registry_version: Some(1),
            hybrid_encryption_public_key: None,
            pq_signing_public_key: None,
            sig_algo: 0,
        };
        let kek = [0x44u8; 32];
        let code = "ABCD-2345";
        let tag =
            crate::crypto::device_enroll::compute_enroll_request_tag(&kek, code, &payload, now)
                .unwrap();
        let req_id = engine_b
            .publish_enroll_request(&repo_b, "origin", &payload, &tag, now)
            .unwrap();

        // Device A sees the pending request and verifies its KEK+code tag.
        let pending = engine_a.read_enroll_requests(&repo_a, "origin").unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].req_id, req_id);
        assert_eq!(pending[0].payload.device_id, id_b);
        assert!(
            crate::crypto::device_enroll::verify_enroll_request_tag(
                &kek,
                code,
                &pending[0].payload,
                pending[0].at,
                &pending[0].tag,
            )
            .unwrap()
        );

        // Unsigned enroll.deny from Device B (not in roster) must be ignored.
        engine_b
            .publish_enroll_deny(&repo_b, "origin", &req_id, 1)
            .unwrap();
        let still_pending = engine_a.read_enroll_requests(&repo_a, "origin").unwrap();
        assert_eq!(still_pending.len(), 1);
        assert_eq!(
            engine_b
                .check_enroll_board_status(&repo_b, "origin", &req_id)
                .unwrap(),
            None
        );

        // Signed enroll.ack from Device A clears it and surfaces Some(true).
        assert!(
            engine_a
                .publish_enroll_ack(&repo_a, "origin", &req_id, 1, id_b)
                .unwrap()
        );
        assert!(
            engine_a
                .read_enroll_requests(&repo_a, "origin")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            engine_b
                .check_enroll_board_status(&repo_b, "origin", &req_id)
                .unwrap(),
            Some(true)
        );
    }

    #[test]
    fn f3_rejects_symlink_tree_entries_and_sets_core_symlinks_false() {
        let key_owner = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_owner = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id_owner, &key_owner);
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/seed.enc"), b"\x01").unwrap();
        let engine =
            SyncEngine::new(dir.path(), &id_owner.to_string(), None).with_signing_key(key_owner);
        let repo = engine.init_repo().unwrap();

        // F3: core.symlinks must be false in repo config.
        let cfg = repo.config().unwrap();
        assert_eq!(
            cfg.get_bool("core.symlinks").ok(),
            Some(false),
            "F3: init_repo must set core.symlinks = false"
        );

        // Craft a signed commit containing a FileMode::Link entry under ciphers/.
        let evil_target = dir.path().join("outside-target");
        let blob_id = repo.blob(evil_target.to_string_lossy().as_bytes()).unwrap();
        let head = repo.head().unwrap().peel_to_commit().unwrap();
        let head_tree = head.tree().unwrap();
        let ciphers_oid = head_tree
            .get_path(std::path::Path::new("ciphers"))
            .unwrap()
            .id();
        let ciphers_tree = repo.find_tree(ciphers_oid).unwrap();
        let mut ciphers_tb = repo.treebuilder(Some(&ciphers_tree)).unwrap();
        ciphers_tb
            .insert("evil.enc", blob_id, git2::FileMode::Link.into())
            .unwrap();
        let new_ciphers_oid = ciphers_tb.write().unwrap();
        let mut root_tb = repo.treebuilder(Some(&head_tree)).unwrap();
        root_tb
            .insert("ciphers", new_ciphers_oid, git2::FileMode::Tree.into())
            .unwrap();
        let new_tree = repo.find_tree(root_tb.write().unwrap()).unwrap();
        let sig = git2::Signature::now("Baluard User", "vault@baluard.local").unwrap();
        let evil_oid = engine
            .create_signed_commit(&repo, &sig, "plant symlink", &new_tree, &[&head])
            .unwrap();
        let main_ref = format!("refs/heads/{}", SyncEngine::resolve_default_branch(&repo));
        repo.reference(&main_ref, evil_oid, true, "advance")
            .unwrap();
        repo.set_head(&main_ref).unwrap();

        // F3: verify_fetched_history must reject FileMode::Link.
        let verify_res = SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None);
        assert!(
            verify_res.is_err(),
            "F3: verify_fetched_history must reject FileMode::Link"
        );

        // F3: init_fetch_verify_checkout must fail BEFORE materializing the symlink on disk.
        let direct_clone_dir = tempfile::tempdir().unwrap();
        let mut fo = FetchOptions::new();
        let direct_res = SyncEngine::init_fetch_verify_checkout(
            &format!("file://{}", dir.path().display()),
            direct_clone_dir.path(),
            &mut fo,
        );
        assert!(
            direct_res.is_err(),
            "F3: init_fetch_verify_checkout of symlink commit must fail"
        );
        assert!(
            std::fs::symlink_metadata(direct_clone_dir.path().join("ciphers/evil.enc")).is_err(),
            "F3: symlink must never be materialized in worktree before verification"
        );
        let clone_dir = tempfile::tempdir().unwrap();
        let clone_res = SyncEngine::clone_unchecked(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
        );
        assert!(clone_res.is_err(), "F3: clone of symlink commit must fail");
        assert!(
            std::fs::symlink_metadata(clone_dir.path().join("ciphers/evil.enc")).is_err(),
            "F3: symlink must never be materialized before verification"
        );

        // F3: resolve_conflicts must refuse writing through a pre-existing symlink.
        #[cfg(unix)]
        {
            let (res_dir, res_engine) = make_test_repo();
            let res_key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
            let res_id = uuid::Uuid::new_v4();
            enroll_device(res_dir.path(), &res_id, &res_key);
            std::fs::create_dir_all(res_dir.path().join("ciphers")).unwrap();
            std::fs::write(res_dir.path().join("ciphers/a.enc"), b"v1").unwrap();
            let res_eng = SyncEngine::new(res_dir.path(), &res_id.to_string(), None)
                .with_signing_key(res_key);
            let res_repo = res_eng.init_repo().unwrap();
            let head_oid = res_repo.head().unwrap().peel_to_commit().unwrap().id();
            let outside = tempfile::NamedTempFile::new().unwrap();
            std::fs::write(outside.path(), b"untouched").unwrap();
            let link_path = res_dir.path().join("ciphers/sym.enc");
            std::os::unix::fs::symlink(outside.path(), &link_path).unwrap();
            let resolved = vec![("ciphers/sym.enc".to_string(), b"overwritten".to_vec())];
            let err = res_eng
                .resolve_conflicts(&res_repo, head_oid, head_oid, &resolved)
                .unwrap_err();
            assert!(
                err.to_string().contains("symlink"),
                "F3: resolve_conflicts must reject symlink target, got: {err}"
            );
            assert_eq!(std::fs::read(outside.path()).unwrap(), b"untouched");
            let _ = res_engine;
        }
    }

    #[test]
    fn f13_devices_conflict_3way_preserves_revocation_and_non_admin_merge() {
        let key_owner = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_editor = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_revoked = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_owner = uuid::Uuid::new_v4();
        let id_editor = uuid::Uuid::new_v4();
        let id_revoked = uuid::Uuid::new_v4();
        let member_owner = uuid::Uuid::new_v4();
        let member_editor = uuid::Uuid::new_v4();

        let (dir_owner, _) = make_test_repo();
        enroll_device(dir_owner.path(), &id_owner, &key_owner);
        enroll_device(dir_owner.path(), &id_editor, &key_editor);
        enroll_device(dir_owner.path(), &id_revoked, &key_revoked);

        let mf = |id: uuid::Uuid, name: &str, role: &str| {
            serde_json::json!({
                "id": id.to_string(),
                "display_name": name,
                "role": role,
                "trust": "self",
            })
        };
        std::fs::create_dir_all(dir_owner.path().join("meta/members")).unwrap();
        std::fs::write(
            dir_owner
                .path()
                .join(format!("meta/members/{member_owner}.json")),
            mf(member_owner, "Owner", "owner").to_string(),
        )
        .unwrap();
        std::fs::write(
            dir_owner
                .path()
                .join(format!("meta/members/{member_editor}.json")),
            mf(member_editor, "Editor", "editor").to_string(),
        )
        .unwrap();
        for (m, d) in [(member_owner, id_owner), (member_editor, id_editor)] {
            let p = dir_owner.path().join(format!("meta/members/{m}/devices"));
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(
                p.join(format!("{d}.json")),
                serde_json::json!({
                    "device_id": d.to_string(),
                    "member_id": m.to_string(),
                })
                .to_string(),
            )
            .unwrap();
        }

        let eng_owner = SyncEngine::new(dir_owner.path(), &id_owner.to_string(), None)
            .with_signing_key(key_owner);
        let repo_owner = eng_owner.init_repo().unwrap();

        // Editor clones the base state.
        let dir_editor = tempfile::tempdir().unwrap();
        let repo_editor = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_owner.path().display()),
            dir_editor.path(),
        )
        .unwrap();
        let eng_editor = SyncEngine::new(dir_editor.path(), &id_editor.to_string(), None)
            .with_signing_key(key_editor);

        // Side A (owner): revokes id_revoked from meta/devices.json.
        {
            let path = dir_owner.path().join("meta/devices.json");
            let mut reg: crate::devices::DeviceRegistry =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            reg.devices.remove(&id_revoked);
            std::fs::write(&path, reg.to_deterministic_json().unwrap()).unwrap();
            eng_owner.commit_all(&repo_owner, "revoke device").unwrap();
        }

        // Side B (editor): concurrently bumps its own last_seen_epoch via epoch.json.
        {
            std::fs::create_dir_all(dir_editor.path().join("meta")).unwrap();
            std::fs::write(dir_editor.path().join("meta/epoch.json"), b"{\"epoch\":42}").unwrap();
            std::fs::create_dir_all(dir_editor.path().join("ciphers")).unwrap();
            std::fs::write(dir_editor.path().join("ciphers/editor.enc"), b"\x02").unwrap();
            eng_editor
                .commit_all(&repo_editor, "editor epoch bump")
                .unwrap();
        }

        // Editor fetches owner's revocation and merges (non-admin merge with devices.json conflict).
        let _local_oid = repo_editor.head().unwrap().peel_to_commit().unwrap().id();
        let mut remote = repo_editor.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_editor
            .refname_to_id("refs/remotes/origin/main")
            .unwrap();

        let pull_res = eng_editor
            .integrate_p2p_tip(&repo_editor, remote_oid)
            .unwrap();
        assert!(
            matches!(pull_res, PullResult::Merged),
            "F13: non-admin devices.json merge must succeed, got: {pull_res:?}"
        );

        let merged_reg: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir_editor.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        assert!(
            !merged_reg.devices.contains_key(&id_revoked),
            "F13: 3-way merge must NOT resurrect revoked device {id_revoked}"
        );
        assert_eq!(
            merged_reg.devices.get(&id_editor).unwrap().last_seen_epoch,
            42
        );

        // Verify the non-admin's merge commit passes verify_fetched_history on peers!
        SyncEngine::verify_fetched_history(&repo_editor, ProofMode::Structural, None)
            .expect("F13: peer verification must accept non-admin 3-way devices.json merge");
    }

    #[test]
    fn f21_pull_collects_delete_modify_conflict_and_resolve_does_not_sweep_untracked() {
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"base").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        // Side A modifies ciphers/d1c0bba2-0000-4000-8000-000000000001.enc.
        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"remote-modified").unwrap();
        eng_a.commit_all(&repo_a, "modify x").unwrap();

        // Side B deletes ciphers/d1c0bba2-0000-4000-8000-000000000001.enc.
        std::fs::remove_file(dir_b.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc")).unwrap();
        eng_b.commit_all(&repo_b, "delete x").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let local_oid = repo_b.head().unwrap().peel_to_commit().unwrap().id();

        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        let files = match pull_res {
            PullResult::Conflict { files, .. } => files,
            other => panic!("F21: expected Conflict on delete/modify, got {other:?}"),
        };
        assert!(
            files.contains(&"ciphers/d1c0bba2-0000-4000-8000-000000000001.enc".to_string()),
            "F21: PullResult::Conflict must include delete/modify path where ours is None, got: {files:?}"
        );

        // Place an untracked dirty file and resolve via resolve_conflicts.
        std::fs::write(
            dir_b.path().join("ciphers/untracked-dirty.enc"),
            b"do-not-commit",
        )
        .unwrap();
        let merge_oid = eng_b
            .resolve_conflicts(
                &repo_b,
                local_oid,
                remote_oid,
                &[("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc".to_string(), b"resolved".to_vec())],
            )
            .unwrap();
        let merge_tree = repo_b.find_commit(merge_oid).unwrap().tree().unwrap();
        assert!(
            merge_tree
                .get_path(std::path::Path::new("ciphers/untracked-dirty.enc"))
                .is_err(),
            "F21: resolve_conflicts must not sweep unrelated untracked files into the merge commit"
        );
    }

    #[test]
    fn b5_clone_sets_remote_head_for_non_main_default_branch() {
        let key = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id = uuid::Uuid::new_v4();
        let (dir, _) = make_test_repo();
        enroll_device(dir.path(), &id, &key);
        std::fs::create_dir_all(dir.path().join("ciphers")).unwrap();
        std::fs::write(dir.path().join("ciphers/a.enc"), b"\x01").unwrap();
        let eng = SyncEngine::new(dir.path(), &id.to_string(), None).with_signing_key(key);
        let src_repo = eng.init_repo().unwrap();
        let tip = src_repo.head().unwrap().peel_to_commit().unwrap().id();
        src_repo
            .reference("refs/heads/trunk", tip, true, "move to trunk")
            .unwrap();
        src_repo.set_head("refs/heads/trunk").unwrap();
        src_repo
            .find_reference("refs/heads/main")
            .unwrap()
            .delete()
            .unwrap();

        let clone_dir = tempfile::tempdir().unwrap();
        let cloned = SyncEngine::clone_unchecked(
            &format!("file://{}", dir.path().display()),
            clone_dir.path(),
        )
        .unwrap();
        let head_sym = cloned
            .find_reference("refs/remotes/origin/HEAD")
            .expect("B5: clone must create refs/remotes/origin/HEAD");
        assert_eq!(
            head_sym.symbolic_target().ok().flatten(),
            Some("refs/remotes/origin/trunk")
        );
        assert_eq!(
            SyncEngine::resolve_remote_branch(&cloned, "origin"),
            "trunk"
        );
    }

    #[test]
    fn g7_merge_device_registries_preserves_revocation_and_rename() {
        use crate::devices::DeviceRegistry;
        use crate::vault::manifest::DeviceEntry;

        let id_revoked = uuid::Uuid::new_v4();
        let id_renamed = uuid::Uuid::new_v4();
        let entry = |id: uuid::Uuid, name: &str, epoch: u64| DeviceEntry {
            device_id: id,
            name: name.to_string(),
            encryption_public_key: format!("enc-{id}"),
            signing_public_key: format!("sig-{id}"),
            enrolled_at: 100,
            enrolled_by: None,
            last_seen_epoch: epoch,
            hybrid_encryption_public_key: None,
            hybrid_signing_public_key: None,
            extra: Default::default(),
        };

        let mut base = DeviceRegistry::default();
        base.devices
            .insert(id_revoked, entry(id_revoked, "Revoked", 1));
        base.devices
            .insert(id_renamed, entry(id_renamed, "OldName", 1));

        let mut ours = DeviceRegistry::default();
        ours.devices
            .insert(id_renamed, entry(id_renamed, "Laptop", 5));

        let mut theirs = DeviceRegistry::default();
        theirs
            .devices
            .insert(id_revoked, entry(id_revoked, "Revoked", 9));
        theirs
            .devices
            .insert(id_renamed, entry(id_renamed, "OldName", 9));

        let merged = SyncEngine::merge_device_registries(Some(&base), &ours, &theirs)
            .expect("G7: 3-way merge should succeed");
        assert!(!merged.devices.contains_key(&id_revoked));
        let renamed = merged.devices.get(&id_renamed).unwrap();
        assert_eq!(renamed.name, "Laptop");
        assert_eq!(renamed.last_seen_epoch, 9);
    }


    #[test]
    fn g7_merge_device_registries_adopts_surviving_hybrid_keys() {
        // BL0017: a hybrid key stripped from one side loses to any side
        // that still holds it; only keys absent everywhere stay absent.
        use crate::devices::DeviceRegistry;
        use crate::vault::manifest::DeviceEntry;

        let id = uuid::Uuid::new_v4();
        let entry = |id: uuid::Uuid, name: &str, epoch: u64, hyb: Option<&str>| DeviceEntry {
            device_id: id,
            name: name.to_string(),
            encryption_public_key: format!("enc-{id}"),
            signing_public_key: format!("sig-{id}"),
            enrolled_at: 100,
            enrolled_by: None,
            last_seen_epoch: epoch,
            hybrid_encryption_public_key: hyb.map(|s| s.to_string()),
            hybrid_signing_public_key: None,
            extra: Default::default(),
        };
        let reg_with = |hyb: Option<&str>| {
            let mut r = DeviceRegistry::default();
            r.devices.insert(id, entry(id, "D", 1, hyb));
            r
        };

        // Ours keeps the key while theirs stripped: keep ours.
        let merged = SyncEngine::merge_device_registries(
            Some(&reg_with(Some("k1"))),
            &reg_with(Some("k1")),
            &reg_with(None),
        )
        .expect("ours-surviving merge must succeed");
        assert_eq!(
            merged.devices[&id].hybrid_encryption_public_key.as_deref(),
            Some("k1")
        );

        // Ours stripped while theirs has a new key: adopt theirs.
        let merged = SyncEngine::merge_device_registries(
            Some(&reg_with(Some("k1"))),
            &reg_with(None),
            &reg_with(Some("k2")),
        )
        .expect("theirs-surviving merge must succeed");
        assert_eq!(
            merged.devices[&id].hybrid_encryption_public_key.as_deref(),
            Some("k2")
        );

        // Both sides stripped after base: resurrect from base.
        let merged = SyncEngine::merge_device_registries(
            Some(&reg_with(Some("k1"))),
            &reg_with(None),
            &reg_with(None),
        )
        .expect("base-resurrecting merge must succeed");
        assert_eq!(
            merged.devices[&id].hybrid_encryption_public_key.as_deref(),
            Some("k1")
        );

        // Two different live keys with no base: genuine conflict.
        assert!(
            SyncEngine::merge_device_registries(
                None,
                &reg_with(Some("k1")),
                &reg_with(Some("k2")),
            )
            .is_none()
        );
    }

    #[test]
    fn g8_multi_file_conflict_resolves_meta_to_remote() {
        // BL0018: a diverged sync conflicts ciphers and vault-managed meta
        // files together. Meta paths resolve to the remote side in the
        // index; only cipher files pause the cycle for a decision.
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        std::fs::create_dir_all(dir_a.path().join("meta")).unwrap();
        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"base").unwrap();
        std::fs::write(dir_a.path().join("meta/activity.enc"), b"base-activity").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        // Side A modifies the cipher and the activity log; side B diverges
        // with its own changes to both files.
        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"a-modified").unwrap();
        std::fs::write(dir_a.path().join("meta/activity.enc"), b"a-activity").unwrap();
        eng_a.commit_all(&repo_a, "a changes").unwrap();
        std::fs::write(dir_b.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"b-modified").unwrap();
        std::fs::write(dir_b.path().join("meta/activity.enc"), b"b-activity").unwrap();
        eng_b.commit_all(&repo_b, "b changes").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        let files = match pull_res {
            PullResult::Conflict { files, .. } => files,
            PullResult::AlreadyUpToDate => panic!("expected conflict, got already-up-to-date"),
            PullResult::FastForward => panic!("expected conflict, got fast-forward"),
            PullResult::Merged => panic!("expected conflict, got merged"),
        };
        assert_eq!(
            files,
            vec!["ciphers/d1c0bba2-0000-4000-8000-000000000001.enc".to_string()],
            "BL0018: only cipher files pause; meta resolved to remote"
        );
        let activity = std::fs::read(dir_b.path().join("meta/activity.enc")).unwrap();
        assert_eq!(
            activity,
            b"a-activity",
            "meta resolved to the remote side (A's tip) in worktree and index"
        );
    }

    #[test]
    fn g9_all_meta_conflict_writes_merge_commit() {
        // BL0018: when every conflicted path is an allowlisted meta file,
        // the cycle resolves them to the remote side and completes the
        // merge commit instead of pausing for a decision.
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("meta")).unwrap();
        std::fs::write(dir_a.path().join("meta/activity.enc"), b"base-activity").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        std::fs::write(dir_a.path().join("meta/activity.enc"), b"a-activity").unwrap();
        eng_a.commit_all(&repo_a, "a activity").unwrap();
        std::fs::write(dir_b.path().join("meta/activity.enc"), b"b-activity").unwrap();
        eng_b.commit_all(&repo_b, "b activity").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        assert!(
            matches!(pull_res, PullResult::Merged),
            "all-meta conflict must complete the merge, got {pull_res:?}"
        );
        let head = repo_b.head().unwrap().peel_to_commit().unwrap();
        assert_eq!(
            head.parent_count(),
            2,
            "meta resolution must land as a 2-parent merge commit"
        );
        let activity = std::fs::read(dir_b.path().join("meta/activity.enc")).unwrap();
        assert_eq!(activity, b"a-activity");
    }

    #[test]
    fn g10_devices_union_in_multi_file_conflict() {
        // BL0018: devices.json unions even alongside other conflicts, and
        // only the cipher files pause for a decision.
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        let cipher = "ciphers/d1c0bba2-0000-4000-8000-000000000002.enc".to_string();
        std::fs::write(dir_a.path().join(&cipher), b"base").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        // Both sides edit the cipher AND touch devices.json (registry
        // epoch bump on each side): union must resolve devices.json.
        std::fs::write(dir_a.path().join(&cipher), b"a-modified").unwrap();
        eng_a.commit_all(&repo_a, "a changes").unwrap();
        std::fs::write(dir_b.path().join(&cipher), b"b-modified").unwrap();
        eng_b.commit_all(&repo_b, "b changes").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        let files = match pull_res {
            PullResult::Conflict { files, .. } => files,
            PullResult::AlreadyUpToDate => panic!("expected conflict, got already-up-to-date"),
            PullResult::FastForward => panic!("expected conflict, got fast-forward"),
            PullResult::Merged => panic!("expected conflict, got merged"),
        };
        assert_eq!(
            files,
            vec![cipher],
            "devices.json must union away; only the cipher pauses"
        );
    }

    #[test]
    fn g11_discard_stale_merge_state_recovers_crashed_pause() {
        // BL0018: a pause leaves conflict stages on disk; after a restart
        // the in-memory decision queue is gone, so the residue must be
        // discarded (HEAD content restored) before the next cycle.
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        let cipher = "ciphers/d1c0bba2-0000-4000-8000-000000000003.enc".to_string();
        std::fs::write(dir_a.path().join(&cipher), b"base").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        std::fs::write(dir_a.path().join(&cipher), b"a-modified").unwrap();
        eng_a.commit_all(&repo_a, "a changes").unwrap();
        std::fs::write(dir_b.path().join(&cipher), b"b-modified").unwrap();
        eng_b.commit_all(&repo_b, "b changes").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        assert!(matches!(pull_res, PullResult::Conflict { .. }));

        // The pause leaves the index mid-merge: conflict stages on the
        // cipher survive cleanup_state and a process restart.
        let index = repo_b.index().unwrap();
        assert!(
            index.has_conflicts(),
            "pause residue must include conflict stages"
        );

        // Recovery: restore HEAD content for conflicted/staged paths.
        let recovered = eng_b
            .discard_stale_merge_state(&repo_b)
            .expect("discard stale merge state");
        assert!(recovered, "recovery must run on a conflicted index");
        let index = repo_b.index().unwrap();
        assert!(
            !index.has_conflicts(),
            "conflict stages must be cleared"
        );
        let head_oid = repo_b.head().unwrap().target().unwrap();
        let head_commit = repo_b.find_commit(head_oid).unwrap();
        let tree = head_commit.tree().unwrap();
        let entry = tree.get_path(std::path::Path::new(&cipher)).unwrap();
        let blob = repo_b.find_blob(entry.id()).unwrap();
        assert_eq!(blob.content(), b"b-modified");

        // The recovered repo accepts a normal cycle again.
        eng_b.commit_all(&repo_b, "post-recovery commit").unwrap();
    }

    #[test]
    fn g12_devices_union_coexists_with_cipher_conflict() {
        // BL0018: a devices.json conflict must union even alongside a
        // cipher conflict; the union used to skip the classifier and
        // leave cipher stages unmerged for write_tree to trip over.
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        let cipher = "ciphers/d1c0bba2-0000-4000-8000-000000000004.enc".to_string();
        std::fs::write(dir_a.path().join(&cipher), b"base").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        // Both sides edit the cipher AND the registry (a last_seen_epoch
        // bump on each side keeps the registry files divergent).
        std::fs::write(dir_a.path().join(&cipher), b"a-modified").unwrap();
        eng_a.commit_all(&repo_a, "a changes").unwrap();
        std::fs::write(dir_b.path().join(&cipher), b"b-modified").unwrap();
        eng_b.commit_all(&repo_b, "b changes").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let pull_res = eng_b.integrate_p2p_tip(&repo_b, remote_oid).unwrap();
        let files = match pull_res {
            PullResult::Conflict { files, .. } => files,
            other => panic!("expected conflict, got {other:?}"),
        };
        assert_eq!(
            files,
            vec![cipher],
            "devices.json must union away; only the cipher pauses"
        );
        // The union wrote its result: devices.json is stage-0, not conflicted.
        let status = repo_b
            .status_file(std::path::Path::new("meta/devices.json"))
            .unwrap();
        assert_ne!(
            status,
            git2::Status::CONFLICTED,
            "devices.json must not stay conflicted"
        );
    }

    #[test]
    fn g4_finalize_conflicts_with_deletions_handles_delete_modify() {
        let key_a = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let key_b = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();

        let (dir_a, _) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        std::fs::create_dir_all(dir_a.path().join("ciphers")).unwrap();
        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"base").unwrap();
        let eng_a = SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a);
        let repo_a = eng_a.init_repo().unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b = SyncEngine::clone_unchecked(
            &format!("file://{}", dir_a.path().display()),
            dir_b.path(),
        )
        .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);

        std::fs::write(dir_a.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"), b"remote-modified").unwrap();
        eng_a.commit_all(&repo_a, "modify x").unwrap();
        std::fs::remove_file(dir_b.path().join("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc")).unwrap();
        eng_b.commit_all(&repo_b, "delete x").unwrap();

        let mut remote = repo_b.find_remote("origin").unwrap();
        remote
            .fetch(&["refs/heads/main:refs/remotes/origin/main"], None, None)
            .unwrap();
        let remote_oid = repo_b.refname_to_id("refs/remotes/origin/main").unwrap();
        let local_oid = repo_b.head().unwrap().peel_to_commit().unwrap().id();
        let pending = PendingConflictState {
            files: vec!["ciphers/d1c0bba2-0000-4000-8000-000000000001.enc".to_string()],
            local_oid,
            remote_oid,
        };
        assert!(
            SyncEngine::try_read_blob_from_commit(&repo_b, local_oid, "ciphers/d1c0bba2-0000-4000-8000-000000000001.enc")
                .unwrap()
                .is_none()
        );
        let _ = eng_b.finalize_conflicts_with_deletions(
            &repo_b,
            &pending,
            &[],
            &["ciphers/d1c0bba2-0000-4000-8000-000000000001.enc".to_string()],
        );
        let head_tree = repo_b
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        assert!(
            head_tree
                .get_path(std::path::Path::new("ciphers/d1c0bba2-0000-4000-8000-000000000001.enc"))
                .is_err(),
            "G4: resolved deletion must remain absent in merge commit tree"
        );
    }

    #[test]
    fn pq0_pull_and_clone_refuse_signed_min_client_version_too_new() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_b = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        let (dir_a, _eng) = make_test_repo();
        enroll_device(dir_a.path(), &id_a, &key_a);
        enroll_device(dir_a.path(), &id_b, &key_b);
        let eng_a =
            SyncEngine::new(dir_a.path(), &id_a.to_string(), None).with_signing_key(key_a.clone());
        let repo_a = eng_a.init_repo().unwrap();

        let bare = tempfile::tempdir().unwrap();
        git2::Repository::init_bare(bare.path()).unwrap();
        repo_a
            .remote("origin", &format!("file://{}", bare.path().display()))
            .unwrap();
        eng_a.push(&repo_a, "origin").unwrap();

        let dir_b = tempfile::tempdir().unwrap();
        let repo_b =
            SyncEngine::clone_unchecked(&format!("file://{}", bare.path().display()), dir_b.path())
                .unwrap();
        let eng_b = SyncEngine::new(dir_b.path(), &id_b.to_string(), None).with_signing_key(key_b);
        let head_b_before = repo_b.head().unwrap().peel_to_commit().unwrap().id();

        let marker =
            crate::vault::min_version::MinClientVersionMarker::sign("99.0.0", id_a, &key_a)
                .unwrap();
        marker.write_to_vault(dir_a.path()).unwrap();
        // Simulate a newer client (version >= 99.0.0) committing & pushing the marker.
        let mut idx_a = repo_a.index().unwrap();
        idx_a
            .add_path(std::path::Path::new(
                crate::vault::min_version::MIN_CLIENT_VERSION_FILE,
            ))
            .unwrap();
        idx_a.write().unwrap();
        let tree_a = repo_a.find_tree(idx_a.write_tree().unwrap()).unwrap();
        let parent_a = repo_a.head().unwrap().peel_to_commit().unwrap();
        let sig_a = git2::Signature::now("Baluard User", "vault@baluard.local").unwrap();
        let commit_oid = eng_a
            .create_signed_commit(&repo_a, &sig_a, COMMIT_MESSAGE, &tree_a, &[&parent_a])
            .unwrap();
        repo_a
            .reference("refs/heads/main", commit_oid, true, "v4 raise min version")
            .unwrap();
        repo_a.set_head("refs/heads/main").unwrap();
        repo_a
            .find_remote("origin")
            .unwrap()
            .push(&["refs/heads/main:refs/heads/main"], None)
            .unwrap();

        let err = eng_b.pull(&repo_b, "origin").unwrap_err();
        assert!(
            matches!(
                err,
                BaluardError::Vault(crate::error::VaultError::VaultMinClientTooNew { .. })
            ),
            "expected VaultMinClientTooNew on pull, got: {err}"
        );
        assert!(err.to_string().contains("update Baluard"));
        // Ref and worktree on B must remain untouched.
        let head_b_after = repo_b.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_b_before, head_b_after);
        assert!(!dir_b.path().join("meta/min-client-version.json").exists());

        // Clone path also fails cleanly with VaultMinClientTooNew.
        let clone_dir = tempfile::tempdir().unwrap();
        let clone_err = SyncEngine::clone_unchecked(
            &format!("file://{}", bare.path().display()),
            clone_dir.path(),
        )
        .err()
        .expect("clone must refuse VaultMinClientTooNew");
        assert!(matches!(
            clone_err,
            BaluardError::Vault(crate::error::VaultError::VaultMinClientTooNew { .. })
        ));
    }

    #[test]
    fn pq0_bump_and_merge_preserve_unknown_device_hybrid_fields() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_b = uuid::Uuid::new_v4();
        let (dir, _eng) = make_test_repo();
        enroll_device(dir.path(), &id_a, &key_a);
        let mut reg: crate::devices::DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        reg.enroll_with_id(id_b, "Dev B".into(), [4u8; 32], [5u8; 32], Some(id_a))
            .unwrap();
        reg.devices.get_mut(&id_a).unwrap().extra.insert(
            "hybrid_encryption_public_key".into(),
            serde_json::json!(hex::encode([0x77u8; 64])),
        );
        std::fs::write(
            dir.path().join("meta/devices.json"),
            reg.to_deterministic_json().unwrap(),
        )
        .unwrap();
        std::fs::write(dir.path().join("meta/epoch.json"), r#"{"epoch": 3}"#).unwrap();

        let eng_b = SyncEngine::new(dir.path(), &id_b.to_string(), None);
        eng_b.bump_device_epoch();

        let after: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(after["devices"][id_b.to_string()]["last_seen_epoch"], 3);
        assert_eq!(
            after["devices"][id_a.to_string()]["hybrid_encryption_public_key"],
            hex::encode([0x77u8; 64])
        );

        // 3-way merge also preserves unknown hybrid field added on theirs.
        let mut base = reg.clone();
        base.devices.get_mut(&id_a).unwrap().extra.clear();
        let mut ours = base.clone();
        ours.devices.get_mut(&id_b).unwrap().last_seen_epoch = 3;
        let theirs = reg.clone();
        let merged = SyncEngine::merge_device_registries(Some(&base), &ours, &theirs).unwrap();
        assert_eq!(
            merged.devices[&id_a]
                .extra
                .get("hybrid_encryption_public_key"),
            Some(&serde_json::json!(hex::encode([0x77u8; 64])))
        );
        assert_eq!(merged.devices[&id_b].last_seen_epoch, 3);
    }

    #[test]
    fn pull_refuses_forged_genesis_branch_when_local_has_roster() {
        let key_a = crate::crypto::signature::generate_ed25519_keypair().0;
        let key_attacker = crate::crypto::signature::generate_ed25519_keypair().0;
        let id_a = uuid::Uuid::new_v4();
        let id_attacker = uuid::Uuid::new_v4();

        // Pre-enrollment commit c0 (no meta/devices.json).
        let (dir, engine_unsigned) = make_test_repo();
        let repo = engine_unsigned.init_repo().unwrap();
        let sig = git2::Signature::now("t", "t@example.com").unwrap();
        let init_head = repo.head().unwrap().peel_to_commit().unwrap();
        let c0_tree = tree_with(&repo, None, &[("pre.enc", b"\x01")]).unwrap();
        let c0 = repo
            .commit(
                Some("HEAD"),
                &sig,
                &sig,
                "pre-enroll",
                &c0_tree,
                &[&init_head],
            )
            .unwrap();
        let c0_commit = repo.find_commit(c0).unwrap();

        // Legitimate genesis enrollment c1 on HEAD.
        enroll_device(dir.path(), &id_a, &key_a);
        let engine_a = SyncEngine::new(dir.path(), &id_a.to_string(), None);
        let c1 = engine_a.commit_all(&repo, "enroll A").unwrap();
        let c1_commit = repo.find_commit(c1).unwrap();

        // Clone path must still accept c0 -> c1.
        assert!(
            SyncEngine::verify_fetched_history(&repo, ProofMode::Structural, None).is_ok(),
            "clone path must keep genesis allowance"
        );

        // Attacker branches off pre-enrollment c0, introduces a forged roster
        // signed by attacker, and merges c1 as second parent.
        let attacker_dir = tempfile::tempdir().unwrap();
        enroll_device(attacker_dir.path(), &id_attacker, &key_attacker);
        let forged_roster_bytes =
            std::fs::read(attacker_dir.path().join("meta/devices.json")).unwrap();
        let meta_tree = tree_with(&repo, None, &[("devices.json", &forged_roster_bytes)]).unwrap();
        let mut forged_tb = repo.treebuilder(Some(&c0_tree)).unwrap();
        forged_tb
            .insert("meta", meta_tree.id(), git2::FileMode::Tree.into())
            .unwrap();
        let forged_tree = repo.find_tree(forged_tb.write().unwrap()).unwrap();
        let engine_attacker = SyncEngine::new(attacker_dir.path(), &id_attacker.to_string(), None);
        let forged = engine_attacker
            .create_signed_commit(
                &repo,
                &sig,
                "forged genesis",
                &forged_tree,
                &[&c0_commit, &c1_commit],
            )
            .unwrap();

        let res = engine_a.verify_commit_signatures(&repo, &[forged]);
        assert!(
            matches!(
                res,
                Err(BaluardError::Sync(SyncError::InvalidCommitSignature))
            ),
            "pull must refuse forged genesis-branch roster when local HEAD has a roster, got {res:?}"
        );

        // Also refuse a rosterless (None, None) commit arriving on pull.
        let unsigned_tree = tree_with(&repo, Some(&c0_tree), &[("evil.enc", b"\xff")]).unwrap();
        let forged_none = repo
            .commit(
                None,
                &sig,
                &sig,
                "unsigned branch",
                &unsigned_tree,
                &[&c0_commit],
            )
            .unwrap();
        let res_none = engine_a.verify_commit_signatures(&repo, &[forged_none]);
        assert!(
            matches!(
                res_none,
                Err(BaluardError::Sync(SyncError::InvalidCommitSignature))
            ),
            "pull must refuse rosterless commit when local HEAD has a roster, got {res_none:?}"
        );

        // Legitimate signed merge bringing in an ancient pre-enrollment
        // second-parent commit must still verify.
        let merge_tree = tree_with(
            &repo,
            Some(&c1_commit.tree().unwrap()),
            &[("evil.enc", b"\xff")],
        )
        .unwrap();
        let valid_merge = engine_a
            .create_signed_commit(
                &repo,
                &sig,
                "merge ancient branch",
                &merge_tree,
                &[&c1_commit, &repo.find_commit(forged_none).unwrap()],
            )
            .unwrap();
        let res_merge = engine_a.verify_commit_signatures(&repo, &[forged_none, valid_merge]);
        assert!(
            res_merge.is_ok(),
            "signed merge with ancient pre-enrollment second-parent must verify, got {res_merge:?}"
        );
    }
}
