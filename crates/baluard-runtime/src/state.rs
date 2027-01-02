//! Vault state management for the daemon.
//!
//! Holds an unlocked VaultHandle in memory behind a shared lock.
//! The daemon routes gateway actions through this state.

use crate::domains::devices::PendingRemoteEnrollState;
use crate::domains::spaces::vault_transport_coords_by_id;
use baluard_core::vault::handle::VaultHandle;
use base64::Engine;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// (folders, tags, trash, archived) envelope metas shared by the full and
/// snapshot-id envelope builders.
use tokio::sync::RwLock;
use zeroize::Zeroizing;

/// UI-facing masked conflict. NO secret values; field labels + a sensitive
/// flag only. Mirrors `PendingConflict` in the frontend contract
/// (`docs/adr/0093-conflict-resolution-panel.md`).
#[derive(serde::Serialize)]
pub(crate) struct MaskedConflict {
    pub(crate) name: String,
    pub(crate) cipher_type: String,
    pub(crate) fields: Vec<MaskedField>,
    /// Set when the conflict is a type change: the two side type tokens
    /// (lowercase, matching the frontend `types.*` i18n keys). Type names
    /// are not secrets; the values of the change stay masked.
    pub(crate) type_changed: bool,
    pub(crate) type_local: Option<String>,
    pub(crate) type_remote: Option<String>,
}

#[derive(serde::Serialize)]
pub(crate) struct MaskedField {
    key: String,
    label: String,
    sensitive: bool,
}

/// Build a `MaskedConflict` from the local decrypted cipher + the engine's
/// `ConflictInfo`. `ConflictInfo.conflicting_fields` carries plaintext
/// local/remote values (intentionally not Serialize); we surface ONLY the
/// field name + a coarse sensitive classification, never the value.
pub(crate) fn mask_conflict(
    local: &baluard_core::types::Cipher,
    info: &baluard_core::sync::conflict::ConflictInfo,
) -> MaskedConflict {
    // Coarse sensitive-field classifier. Mirrors the semantic groups in
    // conflict.rs (username/password/totp atomic) + card/ssh private material.
    const SENSITIVE_KEYS: &[&str] = &[
        "password",
        "totp_uri",
        "code",
        "number",
        "private_key",
        "passphrase",
    ];
    let type_conflict = info
        .conflicting_fields
        .iter()
        .find(|f| f.field_name == "type");
    let fields = info
        .conflicting_fields
        .iter()
        .filter(|f| f.field_name != "type")
        .map(|f| {
            let key = f.field_name.clone();
            let sensitive = SENSITIVE_KEYS.iter().any(|s| key == *s)
                || key.contains("private")
                || key.contains("secret");
            MaskedField {
                label: key.clone(),
                key,
                sensitive,
            }
        })
        .collect();
    MaskedConflict {
        name: local.name.clone(),
        cipher_type: format!("{:?}", local.kind.cipher_type()).to_lowercase(),
        fields,
        type_changed: type_conflict.is_some(),
        type_local: Some(format!("{:?}", local.kind.cipher_type()).to_lowercase()),
        type_remote: type_conflict.map(|f| f.remote_value.to_lowercase()),
    }
}

/// Window in which a daemon-observed master-password proof legitimizes a
/// bridge `user_verified: true` claim. A ceremony window, not a session.
pub const UV_VERIFICATION_TTL_SECONDS: u64 = 300;

/// Window in which a daemon-observed `reprompt_verify` proof unlocks
/// secret fields of reprompt-protected ciphers.
pub const REPROMPT_WINDOW_SECONDS: u64 = 30;

/// Shared vault state accessible from all connection handlers.
pub struct VaultState {
    /// Path to the vault directory on disk.
    pub vault_path: PathBuf,
    /// Batch favicon backfill job state (start/cancel/status).
    pub icon_backfill: crate::icon_backfill::IconBackfillJob,
    /// The vault handle. None = not opened or locked.
    pub(crate) inner: Arc<RwLock<Option<VaultHandle>>>,
    /// R7-2: Session authorization token. Generated on unlock.
    /// Any same-UID process connecting after unlock must present this token
    /// to access cipher data. Prevents the daemon from being a full-vault oracle.
    session_token: RwLock<Option<String>>,
    /// H6 fix: Timestamp when session token was created (epoch seconds).
    /// Token expires after SESSION_TOKEN_TTL_SECONDS — except under the
    /// OnAppExit timeout policy (see session_token_ttl_exempt).
    session_token_created: AtomicU64,
    /// When the vault's timeout policy is OnAppExit, the wall-clock token
    /// TTL never applies: the idle-lock walker honors OnAppExit ("no
    /// maximum cap"), and a TTL that slides only on authenticated requests
    /// kills the session while the window is hidden (tray hide / macOS
    /// AppNap) precisely because no requests arrive. Refreshed at unlock
    /// and when settings_set changes vault_timeout.
    session_token_ttl_exempt: AtomicBool,
    /// P1c: Lock generation counter. Bumped on every `lock()`; the session
    /// token is only valid while its mint-time generation matches. Even if
    /// a future lock path forgets to clear the token, a stale token dies
    /// here (defense in depth for the lock chokepoint cascade).
    pub(crate) session_generation: AtomicU64,
    pub(crate) autosync_lock_generation: AtomicU64,
    /// D80: peer-bound agent grants; invalidated through the same lock
    /// generation so explicit/auto lock needs no extra grant scan.
    pub(crate) agent_grants: crate::agents::AgentGrants,
    /// Epoch seconds of the last daemon-observed master-password proof
    /// (password unlock or the passkey.verify route); 0 = never. The
    /// bridge gate honors a `user_verified: true` claim only within
    /// UV_VERIFICATION_TTL_SECONDS of this stamp. Cleared by lock(); the
    /// quick-unlock paths (PIN, biometric, KEK) deliberately never stamp.
    pub(crate) uv_verified_at: AtomicU64,
    /// Epoch seconds of the last daemon-observed `reprompt_verify` proof;
    /// 0 = never. Cleared by lock(); expires after REPROMPT_WINDOW_SECONDS.
    pub(crate) reprompt_verified_at: AtomicU64,
    /// P1c: Generation at which the current token was minted (0 = none).
    session_token_generation: AtomicU64,
    /// Last activity timestamp (seconds since epoch). Updated on every IPC request.
    last_activity: AtomicU64,
    /// Cover commit scheduler handle. Cancelled on lock.
    cover_timer: Arc<RwLock<Option<tokio::task::JoinHandle<()>>>>,
    /// M1: serializes device-file read-modify-write cycles (enable /
    /// disable / consent / password change). Two racing ops can
    /// interleave the seal and keywrap halves and strand the vault.
    pub(crate) devkey_ops: tokio::sync::Mutex<()>,
    /// Whether a post-mutation cover commit is already pending.
    /// Prevents spawning multiple cover tasks from rapid sequential edits.
    cover_pending: Arc<std::sync::atomic::AtomicBool>,
    /// Legacy Contact view session: unlocked from a kit, read-only by
    /// daemon allowlist. Never true for owner sessions.
    pub(crate) contact_view: std::sync::atomic::AtomicBool,
    /// Session counter incremented on every lock. Orphaned cover tasks
    /// check this and bail if the session has changed.
    cover_session: Arc<AtomicU64>,
    /// Phase 1: WebAuthn ceremony state cache (300s TTL).
    pub ceremony_cache: baluard_core::crypto::webauthn::CeremonyCache,
    /// Session-bound PIN Quick Unlock escrow. None = PIN not enabled this
    /// session. Survives soft-lock (separate from `inner`); dies on close /
    /// daemon restart. See `pin::PinEscrow` for the security model.
    pub(crate) pin: tokio::sync::Mutex<Option<crate::pin::PinEscrow>>,
    /// In-memory pending remote device-enrollment ceremony (ADR 0120).
    pub(crate) pending_enroll: tokio::sync::Mutex<Option<PendingRemoteEnrollState>>,
    /// Wrong-PIN attempt counter. On reaching `pin::MAX_PIN_FAILURES` the
    /// escrow is destroyed (master password becomes mandatory again).
    pub(crate) pin_failures: std::sync::atomic::AtomicU32,
    /// Auto-sync coordinator. Activated on unlock when the vault has a remote
    /// + connected provider. Cheap clone (Arc inside).
    pub autosync: crate::autosync::AutoSyncHandle,
    /// Optional enterprise audit event queue/reporter (disabled by default).
    pub audit_reporter: crate::audit_reporter::AuditReporter,
    /// Optional P2P sync lifecycle manager (ADR 0113).
    #[cfg(feature = "p2p")]
    pub p2p: crate::p2p::P2pManager,
    /// ADR 0102: the mobile app layer flips this off so a locked store build
    /// never auto-activates sync on unlock. Arc so all clones share one switch.
    pub(crate) autosync_allowed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl VaultState {
    pub(crate) fn reprompt_fresh(&self) -> bool {
        let stamped = self.reprompt_verified_at.load(Ordering::Relaxed);
        if stamped == 0 {
            return false;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(stamped) < REPROMPT_WINDOW_SECONDS
    }
}

impl Drop for VaultState {
    fn drop(&mut self) {
        // The runtime state owns the session lifecycle; temporary core
        // handles (reprompt, migration) must not clear another session's
        // cache when they drop.
        baluard_core::vault::handle::clear_cached_device_signing_keys_for_vault(&self.vault_path);
    }
}

/// True when a conflict side's stored schema cannot be modeled by this
/// build: a known-newer schema number, or an out-of-range integer the
/// strict reader clamps into ItemSchemaTooNew (e.g. 5000000000). The
/// merge and keep_both gates refuse typed work on this signal so newer
/// fields are never stripped into a merge commit.
pub(crate) fn schema_blocks_typed_merge(result: &Result<u32, baluard_core::BaluardError>) -> bool {
    match result {
        Ok(schema) if *schema > baluard_core::types::ITEM_SCHEMA_VERSION => true,
        Err(baluard_core::BaluardError::Vault(
            baluard_core::error::VaultError::ItemSchemaTooNew(_),
        )) => true,
        _ => false,
    }
}

/// Keep set for compaction over already-decrypted ciphers. An empty pin
/// is grandfathered-on-main only while the tracked file exists locally;
/// an empty pin with no file means an older build re-serialized the
/// metadata for a line-carried blob, and compacting would prune the only
/// copy.
pub(crate) fn compact_keep_pins(
    decrypted: &[(
        uuid::Uuid,
        Vec<baluard_core::vault::attachment::AttachmentMeta>,
    )],
    vault_path: &std::path::Path,
) -> Result<std::collections::HashSet<String>, String> {
    let mut keep = std::collections::HashSet::new();
    for (cipher_id, attachments) in decrypted {
        for a in attachments {
            if a.blob_sha256.is_empty() {
                // Pre-pin metadata: the file may have been published to
                // the line by another device's worktree scan (content
                // hash), so hashing it here is what keeps the line entry
                // alive through compaction — skipping it would reclaim a
                // blob the entry still references.
                let f = vault_path
                    .join("entries")
                    .join(cipher_id.to_string())
                    .join("attachments")
                    .join(format!("{}.enc", a.id));
                if !f.exists() {
                    return Err(
                        "Some entries were last saved by an older app version; update every device and re-save those entries, then compact again"
                            .into(),
                    );
                }
                let bytes = std::fs::read(&f).map_err(|e| format!("legacy blob read: {e}"))?;
                keep.insert(baluard_core::vault::attachment::blob_sha256(&bytes));
                continue;
            }
            keep.insert(a.blob_sha256.clone());
        }
    }
    Ok(keep)
}

impl VaultState {
    pub fn auth(&self) -> crate::domains::AuthHandle<'_> {
        crate::domains::AuthHandle(self)
    }

    pub fn ciphers(&self) -> crate::domains::CiphersHandle<'_> {
        crate::domains::CiphersHandle(self)
    }

    pub fn spaces(&self) -> crate::domains::SpacesHandle<'_> {
        crate::domains::SpacesHandle(self)
    }

    pub fn devices(&self) -> crate::domains::DevicesHandle<'_> {
        crate::domains::DevicesHandle(self)
    }

    pub fn sync(&self) -> crate::domains::SyncHandle<'_> {
        crate::domains::SyncHandle(self)
    }

    pub fn wire(&self) -> crate::wire::WireAdapter<'_> {
        crate::wire::WireAdapter(self)
    }

    /// Create a new empty state pointing at a vault directory.
    pub fn new(vault_path: PathBuf) -> Self {
        Self::with_contact_view(vault_path, false)
    }

    /// Legacy Contact view constructor: the session is read-only by
    /// daemon allowlist from birth.
    pub fn with_contact_view(vault_path: PathBuf, contact_view: bool) -> Self {
        let autosync = crate::autosync::AutoSyncHandle::new(&vault_path);
        let audit_reporter = crate::audit_reporter::AuditReporter::for_vault(&vault_path);
        Self {
            vault_path,
            icon_backfill: Default::default(),
            inner: Arc::new(RwLock::new(None)),
            session_token: RwLock::new(None),
            session_token_created: AtomicU64::new(0),
            session_token_ttl_exempt: AtomicBool::new(false),
            session_generation: AtomicU64::new(0),
            autosync_lock_generation: AtomicU64::new(0),
            uv_verified_at: AtomicU64::new(0),
            reprompt_verified_at: AtomicU64::new(0),
            session_token_generation: AtomicU64::new(0),
            last_activity: AtomicU64::new(0),
            cover_timer: Arc::new(RwLock::new(None)),
            cover_pending: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            contact_view: std::sync::atomic::AtomicBool::new(contact_view),
            cover_session: Arc::new(AtomicU64::new(0)),
            ceremony_cache: baluard_core::crypto::webauthn::CeremonyCache::new(),
            pin: tokio::sync::Mutex::new(None),
            pending_enroll: tokio::sync::Mutex::new(None),
            devkey_ops: tokio::sync::Mutex::new(()),
            pin_failures: std::sync::atomic::AtomicU32::new(0),
            agent_grants: crate::agents::AgentGrants::new(),
            autosync,
            audit_reporter,
            #[cfg(feature = "p2p")]
            p2p: crate::p2p::P2pManager::new(),
            autosync_allowed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        }
    }

    /// Touch last activity timestamp (called on every IPC request).
    pub fn touch_activity(&self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.last_activity.store(now, Ordering::Relaxed);
    }

    /// Start the periodic cover commit timer.
    /// Fires at random intervals (2-6 hours) to mask inactivity patterns.
    /// Only runs while vault is unlocked. Cancelled on lock.
    pub async fn start_cover_timer(&self) {
        self.stop_cover_timer().await;
        let inner = Arc::clone(&self.inner);
        let vault_path = self.vault_path.clone();

        let handle = tokio::spawn(async move {
            loop {
                // Random interval: 2-6 hours
                let delay_secs = 7200 + (rand::random::<u64>() % 14400);
                tokio::time::sleep(tokio::time::Duration::from_secs(delay_secs)).await;

                // Check vault is still unlocked
                let guard = inner.read().await;
                if let Some(handle) = guard.as_ref()
                    && handle.is_unlocked()
                {
                    drop(guard);
                    #[cfg(feature = "git-sync")]
                    fire_cover_commit_on(&inner, &vault_path).await;
                }
            }
        });

        *self.cover_timer.write().await = Some(handle);
    }

    /// Cancel the cover commit timer.
    pub async fn stop_cover_timer(&self) {
        if let Some(handle) = self.cover_timer.write().await.take() {
            handle.abort();
        }
    }

    /// Schedule a single cover commit at a random delay (30min-4hr).
    /// Deduplicates: if a cover is already pending, this is a no-op.
    /// Orphaned tasks (from lock/re-unlock) bail via session counter.
    /// No-op in non-git-sync builds.
    pub fn schedule_cover_after_commit(&self) {
        #[cfg(not(feature = "git-sync"))]
        {
            return;
        }

        // Dedup: skip if already scheduled
        if self
            .cover_pending
            .compare_exchange(false, true, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let inner = Arc::clone(&self.inner);
        let vault_path = self.vault_path.clone();
        let cover_pending = Arc::clone(&self.cover_pending);
        let cover_session = Arc::clone(&self.cover_session);
        let session_at_spawn = cover_session.load(Ordering::Relaxed);
        tokio::spawn(async move {
            // Random delay: 30min - 4hr
            let delay_secs = 1800 + (rand::random::<u64>() % 12600);
            tokio::time::sleep(tokio::time::Duration::from_secs(delay_secs)).await;

            // Bail if session changed (vault was locked/re-unlocked)
            if cover_session.load(Ordering::Relaxed) != session_at_spawn {
                cover_pending.store(false, Ordering::Relaxed);
                return;
            }

            // Clear pending flag before firing (allows next mutation to reschedule)
            cover_pending.store(false, Ordering::Relaxed);

            let guard = inner.read().await;
            if let Some(handle) = guard.as_ref()
                && handle.is_unlocked()
            {
                drop(guard);
                #[cfg(feature = "git-sync")]
                fire_cover_commit_on(&inner, &vault_path).await;
            }
        });
    }

    /// Fire a cover commit (git-sync only) — delegated to `fire_cover_commit_on`.
    #[allow(dead_code)]
    async fn unused_cover_placeholder(&self) {}

    /// Get seconds since last activity.
    pub fn seconds_since_activity(&self) -> u64 {
        let last = self.last_activity.load(Ordering::Relaxed);
        if last == 0 {
            return 0;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(last)
    }

    /// Decide whether this single vault should auto-lock now. Reads its own
    /// `vault_timeout` policy from settings + `last_activity`. Returns `false`
    /// for any locked or unopened vault (nothing to do).
    ///
    /// Used by the Phase 6 host walker. The actual `lock()` happens in the
    /// caller so this method is side-effect free (no cover-timer /
    /// session-token churn on a `false`).
    ///
    /// Policy mapping:
    /// - `Minutes(n)` -> idle check (elapsed >= n minutes)
    /// - `OnAppExit` -> never by idle (the vault locks when the app exits)
    /// - `Immediately` -> never here (driven by the desktop blur event, not
    ///   the walker; see `vaults.on_app_blur`)
    ///
    /// No maximum cap: the user's explicit choice is respected. The natural
    /// backstop is app exit (the daemon sidecar dies on quit, keys are
    /// in-memory only) + manual lock.
    pub async fn should_auto_lock(&self) -> bool {
        let timeout_minutes = {
            let guard = self.inner.read().await;
            let Some(handle) = guard.as_ref() else {
                return false; // no vault open
            };
            if !handle.is_unlocked() {
                return false; // already locked
            }
            handle
                .get_settings()
                .ok()
                .map(|s| s.vault_timeout)
                .unwrap_or_default()
                .idle_minutes()
        };

        let Some(timeout_minutes) = timeout_minutes else {
            return false; // OnAppExit / Immediately -> not idle-timed
        };

        let elapsed = self.seconds_since_activity();
        let timeout_secs = (timeout_minutes as u64) * 60;
        elapsed >= timeout_secs
    }

    /// Read this vault's timeout policy. Falls back to the default when the
    /// vault is closed/locked or settings can't be read. Used by the desktop
    /// blur event to decide whether this vault locks on app background.
    pub async fn timeout_policy(&self) -> baluard_core::vault::manifest::VaultTimeout {
        let guard = self.inner.read().await;
        let Some(handle) = guard.as_ref() else {
            return baluard_core::vault::manifest::VaultTimeout::default_for_new();
        };
        handle
            .get_settings()
            .map(|s| s.vault_timeout)
            .unwrap_or_default()
    }

    /// Open a vault from disk (locked state).
    pub async fn open(&self) -> Result<(), String> {
        let handle = VaultHandle::open(&self.vault_path)
            .map_err(|e| format!("Failed to open vault: {e}"))?;
        let mut guard = self.inner.write().await;
        *guard = Some(handle);
        Ok(())
    }

    pub async fn devkey_seal(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let g = self.inner.read().await;
        g.as_ref().and_then(|h| h.devkey_seal())
    }

    /// Enrollment-proof verifier from the unlocked handle; `None` while
    /// locked. Threads root-keyed proof verification into sync paths the
    /// same way devkey_seal threads commit signing.
    pub async fn enroll_verify_key(&self) -> Option<baluard_core::sync::engine::EnrollVerifyKey> {
        let g = self.inner.read().await;
        g.as_ref().and_then(|h| h.enroll_verify_key())
    }

    /// Unlock the vault with the master password.
    ///
    /// KDF derivation (Argon2id) runs OUTSIDE the write lock to avoid
    /// blocking all reads during the expensive derivation (~300ms-1s).
    /// Opens the vault once, unlocks it, then swaps it in.
    pub async fn unlock(
        &self,
        master_password: &str,
    ) -> Result<(), baluard_core::error::BaluardError> {
        let lock_gen = self.session_generation.load(Ordering::Relaxed);
        // Quick check: already unlocked?
        {
            let guard = self.inner.read().await;
            if let Some(ref handle) = *guard
                && handle.is_unlocked()
            {
                drop(guard);
                // A session token is a bearer capability: minting or
                // acknowledging one demands the master password, the
                // same canary oracle a locked unlock pays first. The
                // short-circuit skips the tail, never the proof.
                self.auth()
                    .verify_master_password(master_password)
                    .await
                    .map_err(|e| match e {
                        crate::error::RuntimeError::WrongPassword => {
                            baluard_core::error::BaluardError::from(
                                baluard_core::error::VaultError::PasswordMismatch,
                            )
                        }
                        crate::error::RuntimeError::Core(ce) => ce,
                        other => baluard_core::error::BaluardError::from(
                            baluard_core::error::VaultError::Metadata(other.to_string()),
                        ),
                    })?;
                if self.session_generation.load(Ordering::Relaxed) == lock_gen {
                    self.auth().stamp_uv_verification();
                }
                if self.get_session_token().await.is_none() {
                    return self.finish_unlock_already_open().await;
                }
                return Ok(());
            }
        }

        // Open a fresh handle and derive the KEK on a blocking thread:
        // Argon2id pins a worker for ~1s and 64-256MB otherwise.
        let vault_path = self.vault_path.clone();
        let password = Zeroizing::new(master_password.to_string());
        let new_handle = tokio::task::spawn_blocking(
            move || -> Result<VaultHandle, baluard_core::error::BaluardError> {
                let mut h = VaultHandle::open(&vault_path)?;
                h.unlock(&password)?;
                Ok(h)
            },
        )
        .await
        .map_err(|e| {
            baluard_core::error::BaluardError::from(baluard_core::error::VaultError::Metadata(
                format!("unlock task: {e}"),
            ))
        })??;

        self.finish_unlock(new_handle).await?;
        if self.session_generation.load(Ordering::Relaxed) == lock_gen {
            self.auth().stamp_uv_verification();
        }
        Ok(())
    }

    /// Session-only unlock landing: swap in the handle and mint the
    /// session token. The Android :autofill process lands here — the
    /// sync tail would run git writes in the memory-capped process
    /// concurrently with the main app's coordinator (per-process
    /// cycle_lock does not protect across processes).
    pub(crate) async fn finish_unlock_session(
        &self,
        new_handle: baluard_core::vault::handle::VaultHandle,
    ) -> Result<(), baluard_core::error::BaluardError> {
        // Swap in the unlocked handle under write lock
        let mut guard = self.inner.write().await;
        // Double-check: another thread may have unlocked while we waited
        if let Some(ref handle) = *guard
            && handle.is_unlocked()
        {
            // Another thread won the race. Discard our handle (keys zeroize on drop).
            return Ok(());
        }
        *guard = Some(new_handle);

        // R7-2: Generate session token on unlock
        let mut token_guard = self.session_token.write().await;
        *token_guard = Some(generate_session_token());
        self.session_token_generation.store(
            self.session_generation.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.session_token_created.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );
        drop(token_guard);
        // Derive from the guard we already hold: timeout_policy() would
        // re-enter inner.read() while this fn still holds inner.write()
        // (tokio RwLock is not reentrant — same-task deadlock).
        let exempt = guard
            .as_ref()
            .map(|handle| {
                matches!(
                    handle.get_settings().map(|s| s.vault_timeout),
                    Ok(baluard_core::vault::manifest::VaultTimeout::OnAppExit)
                )
            })
            .unwrap_or(false);
        self.session_token_ttl_exempt
            .store(exempt, Ordering::Relaxed);
        self.touch_activity();

        Ok(())
    }

    /// Full unlock landing: session swap + token, then the unlock-time
    /// sync/sweep tail. unlock, unlock_with_kek and pin_unlock (daemon,
    /// desktop and mobile-main processes) all land here.
    pub(crate) async fn finish_unlock(
        &self,
        new_handle: baluard_core::vault::handle::VaultHandle,
    ) -> Result<(), baluard_core::error::BaluardError> {
        self.finish_unlock_session(new_handle).await?;
        self.run_unlock_sync_tail().await;
        Ok(())
    }

    /// Mint a fresh session token (caller has proven a credential).
    pub(crate) async fn mint_session_token(&self) {
        let mut token_guard = self.session_token.write().await;
        *token_guard = Some(generate_session_token());
        self.session_token_generation.store(
            self.session_generation.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.session_token_created.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );
        drop(token_guard);
        self.refresh_session_token_ttl_exempt().await;
        self.touch_activity();
    }

    /// Re-derive whether the wall-clock token TTL is suspended for this
    /// vault (OnAppExit policy). Called at every session mint and when
    /// settings_set changes vault_timeout mid-session; fresh vaults need
    /// no call because the default policy keeps the TTL (the flag's
    /// default).
    async fn refresh_session_token_ttl_exempt(&self) {
        let exempt =
            self.timeout_policy().await == baluard_core::vault::manifest::VaultTimeout::OnAppExit;
        self.session_token_ttl_exempt
            .store(exempt, Ordering::Relaxed);
    }

    /// Full unlock landing for an already-open vault whose token was
    /// lost (4h idle expiry): mint and run the sync tail.
    async fn finish_unlock_already_open(&self) -> Result<(), baluard_core::error::BaluardError> {
        self.mint_session_token().await;
        self.run_unlock_sync_tail().await;
        Ok(())
    }

    /// Unlock-time work shared by every full unlock: device-name
    /// migration, merge-cache refresh, autosync activation, expiry
    /// sweeps. The mobile autofill lean path does not run it.
    async fn run_unlock_sync_tail(&self) {
        // Whether the legacy heartbeat wrote a fresh record this unlock;
        // consumed by the autosync block below (a fresh alive record
        // only protects the owner once it reaches the remote).
        let mut heartbeat_wrote = false;
        let guard = self.inner.read().await;
        let unlock_generation = self.autosync_lock_generation.load(Ordering::SeqCst);
        if !guard.as_ref().is_some_and(|h| h.is_unlocked()) {
            return;
        }
        // C5: fold plaintext device names into settings.enc + strip them from
        // the git-tracked devices.json. Runs on every unlock (idempotent;
        // re-folds names reintroduced by a legacy remote's registry). Runs
        // outside git-sync so non-syncing vaults migrate too. Best-effort:
        // a failure logs and retries on the next unlock.
        if let Some(handle) = guard.as_ref() {
            if let Err(e) = handle.migrate_device_names_into_settings() {
                log::warn!("[state] device-name migration deferred: {e}");
            }
            // G24 device-local merge cache (family-spaces step 7):
            // record the ceiling as of this unlock so locked-vault
            // eligibility stays answerable. Best-effort: a registry
            // hiccup must never block an unlock.
            let ceiling = handle
                .get_settings()
                .map(|s| baluard_core::vault::space::effective_personal_merge(&s, &self.vault_path))
                .unwrap_or(false);
            match baluard_core::vault::registry::VaultRegistry::load_locked() {
                Ok(mut reg) => {
                    if let Some(slug) = reg.slug_for_path(&self.vault_path)
                        && reg.set_merge_cache(&slug, ceiling).is_ok()
                    {
                        let _ = reg.save_locked();
                    }
                }
                Err(e) => log::warn!("[state] merge cache refresh skipped: {e}"),
            }
            // Legacy contact heartbeat: refresh the signed alive record
            // when the last one is over a week old. Best-effort; the next
            // unlock retries.
            match baluard_core::legacy::heartbeat(&self.vault_path, handle) {
                Ok(wrote) => heartbeat_wrote = wrote,
                Err(e) => log::warn!("[state] legacy heartbeat deferred: {e}"),
            }
            self.audit_reporter.record_for_vault(
                &self.vault_path,
                handle.device_id,
                baluard_core::audit_client::AuditEventDraft {
                    event_type: baluard_core::audit_client::event_types::VAULT_UNLOCKED,
                    phase: baluard_core::audit_client::EventPhase::Outcome,
                    ..Default::default()
                },
            );
        }
        if self.audit_reporter.is_enabled() {
            let reporter = self.audit_reporter.clone();
            tokio::spawn(async move {
                reporter.start_periodic_flush().await;
            });
        }

        // M2 fix: activate the auto-sync coordinator immediately on unlock if
        // the vault has a remote. Previously activation was lazy (only on the
        // first sync.autosync_status poll, ~10s after unlock), so edits in that
        // window weren't queued. Device identity comes from the handle; guard
        // the whole thing behind git-sync since the sync check needs the
        // engine.
        #[cfg(feature = "git-sync")]
        {
            // C5: engine identity is the device UUID, not the display name.
            let device_id = guard
                .as_ref()
                .map(|h| h.device_id.to_string())
                .unwrap_or_default();
            // C1: seal subkey from the just-unlocked handle (never the KEK).
            let devkey_seal = guard.as_ref().and_then(|h| h.devkey_seal());
            // Enrollment-proof verifier (public key material only).
            let enroll_vk = guard.as_ref().and_then(|h| h.enroll_verify_key());
            // Persisted P2P flag (ADR 0123 startup dial): read before the
            // guard drops; resume re-reads state under its own checks.
            #[cfg(feature = "p2p")]
            let p2p_persisted = guard
                .as_ref()
                .map(|h| {
                    h.stored_p2p_enabled(&h.device_id.to_string())
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            // Drop the handle guard before the post-unlock tail: the
            // no-remote expiry sweep takes the write lock and would
            // self-deadlock behind it.
            drop(guard);
            if !device_id.is_empty() {
                let has_remote = baluard_core::sync::engine::SyncEngine::new(
                    &self.vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                )
                .open_repo()
                .and_then(|repo| baluard_core::sync::engine::SyncEngine::has_remote(&repo))
                .unwrap_or(false);
                // E2E harness opt-out: explicit sync commands in tests must
                // not race the debounced background push/pull.
                if has_remote
                    && std::env::var("BALUARD_AUTOSYNC").ok().as_deref() != Some("0")
                    && self
                        .activate_autosync_if_generation(
                            unlock_generation,
                            device_id.clone(),
                            devkey_seal,
                            enroll_vk,
                        )
                        .await
                    && self.autosync_allowed.load(Ordering::SeqCst)
                {
                    // Re-arm P2P from the persisted flag when a lock,
                    // background stop, or process kill tore it down
                    // (review B1/R8: the endpoint dies with the session,
                    // the flag outlives it). Resume is a quiet no-op while
                    // running; the user's explicit disable cleared the
                    // flag at the source.
                    #[cfg(feature = "p2p")]
                    if p2p_persisted && let Err(e) = self.sync().p2p_resume().await {
                        log::warn!("[p2p] unlock resume skipped: {e}");
                    }
                    // Pull remote changes the moment the vault opens so the UI
                    // reflects other-device edits immediately (event-driven,
                    // not waiting on the 30-min idle cadence). Spawned off the
                    // unlock IPC path so unlock returns without waiting on a
                    // network fetch; pull_only's generation check no-ops if the
                    // vault is locked before the fetch completes.
                    let handle = self.autosync.clone();
                    // S3-3 (review F1): the expiry sweep must run AFTER the
                    // unlock pull — pull_only force-checkouts the worktree,
                    // which would discard an uncommitted sweep written
                    // before it, and the sweep's file changes only reach
                    // peers once committed. The spawned task pulls first,
                    // sweeps (admin-gated), then nudges autosync so the
                    // rotation commits and pushes on the normal cycle.
                    let inner = Arc::clone(&self.inner);
                    let vault_path = self.vault_path.clone();
                    tokio::spawn(async move {
                        handle.pull_only(device_id.clone()).await;
                        if heartbeat_wrote {
                            // The contact's clone measures silence on the
                            // remote, so the fresh alive record must ride
                            // the commit-and-push cycle — nudged only AFTER
                            // the pull, whose force-checkout would revert
                            // the still-uncommitted record.
                            handle.nudge(device_id.clone()).await;
                        }
                        let migrated_v4 = migrate_vault_to_v4_on(&inner).await;
                        let removed = sweep_grants_if_admin_on(&inner, &vault_path).await;
                        let (vault_id, seats) =
                            sweep_join_approvals_if_admin_on(&inner, &vault_path).await;
                        if migrated_v4 > 0 || removed > 0 || !seats.is_empty() {
                            handle.on_mutation(device_id).await;
                        }
                        // P8c seat upgrades run outside the vault lock.
                        for (username, role) in seats {
                            // Fail toward no seat change: an unresolvable
                            // role upgrades nothing (manual-path parity).
                            let Some(role) = role else {
                                continue;
                            };
                            let permission =
                                if matches!(role, baluard_core::vault::members::MemberRole::Viewer)
                                {
                                    baluard_core::providers::types::CollaboratorPermission::ReadOnly
                                } else {
                                    baluard_core::providers::types::CollaboratorPermission::Write
                                };
                            if let Some(username) = username.filter(|u| !u.trim().is_empty())
                                && let Some(vault_id) = vault_id
                                && let Some((provider, owner, repo)) =
                                    vault_transport_coords_by_id(vault_id)
                            {
                                let _ = crate::providers::add_collaborator(
                                    provider, &owner, &repo, &username, permission,
                                )
                                .await;
                            }
                        }
                    });
                } else {
                    // No remote (or autosync disabled): no pull can race, so migrate and sweep inline.
                    let _ = migrate_vault_to_v4_on(&self.inner).await;
                    let removed = sweep_grants_if_admin_on(&self.inner, &self.vault_path).await;
                    let (vault_id, seats) =
                        sweep_join_approvals_if_admin_on(&self.inner, &self.vault_path).await;
                    if removed > 0 {
                        log::warn!("[state] grant expiry sweep removed expired grants");
                    }
                    for (username, role) in seats {
                        // Fail toward no seat change (manual-path parity).
                        let Some(role) = role else {
                            continue;
                        };
                        let permission =
                            if matches!(role, baluard_core::vault::members::MemberRole::Viewer) {
                                baluard_core::providers::types::CollaboratorPermission::ReadOnly
                            } else {
                                baluard_core::providers::types::CollaboratorPermission::Write
                            };
                        if let Some(username) = username.filter(|u| !u.trim().is_empty())
                            && let Some(vault_id) = vault_id
                            && let Some((provider, owner, repo)) =
                                vault_transport_coords_by_id(vault_id)
                        {
                            let _ = crate::providers::add_collaborator(
                                provider, &owner, &repo, &username, permission,
                            )
                            .await;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(feature = "git-sync")]
async fn fire_cover_commit_on(inner: &RwLock<Option<VaultHandle>>, vault_path: &std::path::Path) {
    let (device_id, devkey_seal) = {
        let guard = inner.read().await;
        let Some(handle) = guard.as_ref() else {
            return;
        };
        if !handle.is_unlocked() {
            return;
        }
        (handle.device_id.to_string(), handle.devkey_seal())
    };
    if device_id.is_empty() {
        return;
    }
    let engine =
        baluard_core::sync::engine::SyncEngine::new(vault_path, &device_id, devkey_seal.as_deref());
    if let Ok(repo) = engine.open_repo() {
        let _ = engine.cover_commit(&repo);
    }
}

async fn migrate_vault_to_v4_on(inner: &RwLock<Option<VaultHandle>>) -> usize {
    let guard = inner.read().await;
    let Some(handle) = guard.as_ref() else {
        return 0;
    };
    if !handle.is_unlocked() {
        return 0;
    }
    match handle.keys().migrate_vault_to_v4() {
        Ok(n) => n,
        Err(e) => {
            log::warn!("[state] v4 vault migration deferred: {e}");
            0
        }
    }
}

async fn sweep_grants_if_admin_on(
    inner: &RwLock<Option<VaultHandle>>,
    vault_path: &std::path::Path,
) -> usize {
    let mut guard = inner.write().await;
    let Some(handle) = guard.as_mut() else {
        return 0;
    };
    if !handle.is_unlocked() {
        return 0;
    }
    let admin_equivalent = !vault_path.join("meta/members").is_dir();
    let is_admin = matches!(
        baluard_core::vault::members::member_role_for_device(vault_path, handle.device_id),
        Some(baluard_core::vault::members::MemberRole::Owner)
            | Some(baluard_core::vault::members::MemberRole::Admin)
    );
    if !(is_admin || admin_equivalent) {
        return 0;
    }
    match handle.spaces_mut().collections_sweep() {
        Ok(rows) => rows.len(),
        Err(e) => {
            log::warn!("[state] grant expiry sweep failed: {e}");
            0
        }
    }
}

async fn sweep_join_approvals_if_admin_on(
    inner: &RwLock<Option<VaultHandle>>,
    vault_path: &std::path::Path,
) -> (
    Option<uuid::Uuid>,
    Vec<(
        Option<String>,
        Option<baluard_core::vault::members::MemberRole>,
    )>,
) {
    let mut guard = inner.write().await;
    let Some(handle) = guard.as_mut() else {
        return (None, Vec::new());
    };
    if !handle.is_unlocked() {
        return (None, Vec::new());
    }
    let vault_id = handle.vault_id;
    let admin_equivalent = !vault_path.join("meta/members").is_dir();
    let is_admin = matches!(
        baluard_core::vault::members::member_role_for_device(vault_path, handle.device_id),
        Some(baluard_core::vault::members::MemberRole::Owner)
            | Some(baluard_core::vault::members::MemberRole::Admin)
    );
    if !(is_admin || admin_equivalent) {
        return (Some(vault_id), Vec::new());
    }
    match handle.get_settings().map(|s| s.join_approval) {
        Ok(baluard_core::vault::manifest::JoinApproval::Code) => {}
        _ => return (Some(vault_id), Vec::new()),
    }
    let (rows, _malformed) = match baluard_core::vault::members::list_requests(&handle.path) {
        Ok(v) => v,
        Err(e) => {
            log::warn!("[state] join queue walk failed: {e}");
            return (Some(vault_id), Vec::new());
        }
    };
    let mut seats = Vec::new();
    for row in rows {
        if !row.secret_ok {
            continue;
        }
        let mut username = None;
        let mut role = None;
        if let Ok(intro) = baluard_core::vault::members::read_request(&handle.path, row.req_id)
            && let Ok(pending) =
                baluard_core::vault::members::read_pending_invite(&handle.path, intro.invite_id)
        {
            username = pending.transport_username;
            role = Some(pending.role);
        }
        match handle.spaces_mut().approve_queued_join(row.req_id) {
            Ok(_) => seats.push((username, role)),
            Err(e) => {
                log::warn!("[state] join auto-approve refused {}: {e}", row.req_id);
            }
        }
    }
    (Some(vault_id), seats)
}

impl VaultState {
    #[allow(dead_code)]
    async fn unused_sweep_placeholder(&self) {}

    /// Activate autosync only if `autosync_lock_generation` still matches
    /// `unlock_generation`. Re-checks after activation so a concurrent
    /// `lock()` cannot leave autosync holding a stale seal.
    #[cfg(feature = "git-sync")]
    pub(crate) async fn activate_autosync_if_generation(
        &self,
        unlock_generation: u64,
        device_id: String,
        devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
        enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    ) -> bool {
        if self.autosync_lock_generation.load(Ordering::SeqCst) != unlock_generation {
            return false;
        }
        self.autosync
            .activate(device_id, devkey_seal, enroll_vk)
            .await;
        if self.autosync_lock_generation.load(Ordering::SeqCst) != unlock_generation {
            self.autosync.deactivate().await;
            // A lock that raced a resume leaves the endpoint running with
            // a live meta IKM: tear it down with the session (review B2).
            #[cfg(feature = "p2p")]
            self.p2p.stop().await;
            return false;
        }
        true
    }

    /// Activate autosync from `sync.autosync_status` only if the vault is
    /// still unlocked, autosync is allowed, and `autosync_lock_generation`
    /// does not advance across the seal copy.
    #[cfg(feature = "git-sync")]
    pub(crate) async fn ensure_autosync_active(&self, device_id: String) {
        if std::env::var("BALUARD_AUTOSYNC").ok().as_deref() == Some("0") {
            return;
        }
        let (lock_gen, devkey_seal, enroll_vk) = {
            let guard = self.inner.read().await;
            let Some(handle) = guard.as_ref().filter(|h| h.is_unlocked()) else {
                return;
            };
            let lock_gen = self.autosync_lock_generation.load(Ordering::SeqCst);
            (lock_gen, handle.devkey_seal(), handle.enroll_verify_key())
        };
        self.activate_autosync_if_generation(lock_gen, device_id, devkey_seal, enroll_vk)
            .await;
    }

    /// Lock the vault, zeroizing keys in memory. Clears the session token.
    pub async fn lock(&self) -> Result<(), String> {
        // P1c: bump the lock generation FIRST — any in-flight or forgotten
        // token minted at the previous generation dies here even if a
        // future code path forgets the explicit clear below (defense in
        // depth for the lock chokepoint cascade).
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        self.uv_verified_at.store(0, Ordering::Relaxed);
        self.reprompt_verified_at.store(0, Ordering::Relaxed);
        // Stop cover timer + auto-sync first
        self.stop_cover_timer().await;
        self.autosync.deactivate().await;
        self.audit_reporter.stop_periodic_flush().await;
        self.cover_pending.store(false, Ordering::Relaxed);
        self.cover_session.fetch_add(1, Ordering::Relaxed);

        let mut guard = self.inner.write().await;
        if let Some(ref mut handle) = *guard {
            self.audit_reporter.record_for_vault(
                &self.vault_path,
                handle.device_id,
                baluard_core::audit_client::AuditEventDraft {
                    event_type: baluard_core::audit_client::event_types::VAULT_LOCKED,
                    phase: baluard_core::audit_client::EventPhase::Outcome,
                    ..Default::default()
                },
            );
            handle.lock();
        }

        // Stop P2P only after the handle locked: a resume that passed the
        // unlock check can no longer start after this point (review B2).
        // The write lock stays held across the stop, so a concurrent
        // resume's snapshot blocks until lock() completes.
        #[cfg(feature = "p2p")]
        self.p2p.stop().await;
        // Bump under the write lock so an unlock tail that read the
        // pre-lock handle cannot activate autosync after handle.lock().
        self.autosync_lock_generation.fetch_add(1, Ordering::SeqCst);
        drop(guard);
        self.autosync.deactivate().await;
        // ADR 0116: MCP yolo windows, read grants, and stdio sessions die
        // on lock with everything else. Fires even when the vault was
        // never opened (the volatile state cannot exist, so it is a no-op).
        baluard_mcp::registry::GLOBAL.vault_locked_by_path(&self.vault_path);
        // R7-2: Invalidate session token on lock
        let mut token_guard = self.session_token.write().await;
        *token_guard = None;
        self.session_token_created.store(0, Ordering::Relaxed);
        self.session_token_generation.store(0, Ordering::Relaxed);
        self.last_activity.store(0, Ordering::Relaxed);
        // Best-effort flush of already-signed events after keys are zeroized.
        let _ = self.audit_reporter.flush_now().await;
        Ok(())
    }

    /// D79 update prep for one vault: wait for any in-flight sync cycle to
    /// finish (bounded), then lock while STILL holding the cycle guard so no
    /// new cycle can start between drain and lock. A wedged network cycle
    /// refuses the update instead of hanging it; the desktop surfaces the
    /// retry. The cycle guard and lock() take locks in the same order the
    /// sync cycle uses (cycle_lock, then inner), so this cannot deadlock.
    pub async fn prepare_for_update(&self) -> Result<(), String> {
        const DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
        self.prepare_for_update_with_timeout(DRAIN_TIMEOUT).await
    }

    pub(crate) async fn prepare_for_update_with_timeout(
        &self,
        drain_timeout: std::time::Duration,
    ) -> Result<(), String> {
        let _cycle = tokio::time::timeout(drain_timeout, self.autosync.cycle_lock_guard())
            .await
            .map_err(|_| "a sync cycle is still running; retry in a moment".to_string())?;
        self.lock().await
    }

    pub async fn has_handle(&self) -> bool {
        self.inner.read().await.is_some()
    }

    /// Check if vault is currently unlocked.
    pub async fn is_unlocked(&self) -> bool {
        let guard = self.inner.read().await;
        guard.as_ref().is_some_and(|h| h.is_unlocked())
    }

    /// This device's UUID (string form). Empty if the vault is closed.
    /// Feeds the autosync coordinator and sync engine (C5: identity is the
    /// id, never the display name).
    /// Resolve this vault's deterministic `vault_id` as a string, for
    /// namespacing per-vault keychain entries. Prefers the loaded handle's
    /// id (available even while locked); falls back to deriving it from
    /// on-disk KDF params when the handle is not yet open.
    pub async fn vault_id_str(&self) -> Result<String, String> {
        if let Some(handle) = self.inner.read().await.as_ref() {
            return Ok(handle.vault_id.to_string());
        }
        baluard_core::vault::handle::VaultHandle::vault_id_for_path(&self.vault_path)
            .map(|u| u.to_string())
            .map_err(|e| format!("{e}"))
    }

    pub async fn device_id(&self) -> String {
        let guard = self.inner.read().await;
        guard
            .as_ref()
            .map(|h| h.device_id.to_string())
            .unwrap_or_default()
    }

    /// This device's display name (audit C5: primary source is the encrypted
    /// settings map; the registry file is the pre-migration fallback). Empty
    /// if the vault is locked or the device isn't registered. Exposed for the
    /// mobile FFI layer so the OS lifecycle host doesn't have to thread the
    /// name through every sync event callback (plan §3.5).
    pub async fn device_name(&self) -> String {
        let guard = self.inner.read().await;
        let Some(h) = guard.as_ref() else {
            return String::new();
        };
        if let Some(name) = h.device_display_names().get(&h.device_id.to_string()) {
            return name.clone();
        }
        // Pre-migration fallback: name still in the registry file.
        h.device_manager
            .registry()
            .devices
            .get(&h.device_id)
            .map(|d| d.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_default()
    }

    /// Re-unlock the vault with a pre-derived KEK, skipping the Argon2id KDF.
    /// This is the autofill / extension quick-unlock path (plan §3.2): the
    /// caller retrieves the biometric-gated KEK from the platform keychain
    /// (StrongBox / Secure Enclave) and passes it here. The master-password
    /// Get current vault settings as JSON.
    /// Merges encrypted profile data (display_name, subtitle, avatar_ext) from profile.enc.
    pub async fn settings_get(&self) -> Result<String, String> {
        let guard = self.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        let mut settings = handle.get_settings().map_err(|e| format!("{e}"))?;
        // Merge encrypted profile fields (if available).
        // Note: load_profile() may write settings.json (strips stale identity fields
        // from crash window). Safe because write_vault_file uses atomic rename, but
        // semantically a write inside a read-locked context.
        if let Ok(profile) = handle.load_profile() {
            settings.display_name = profile.display_name;
            settings.subtitle = profile.subtitle;
            settings.avatar_ext = profile.avatar_ext;
        }
        serde_json::to_string(&settings).map_err(|e| format!("settings serialization: {e}"))
    }

    /// Update vault settings from partial JSON.
    /// Shared gate for writes to git-tracked vault meta (settings,
    /// profile, avatar): legacy personal vaults pass (the founder
    /// manages); team vaults require Owner/Admin. A member writing
    /// tracked meta would commit fine locally and be refused at every
    /// peer pull, wedging the whole space — refuse here instead.
    pub(crate) async fn is_managing_device(
        vault_path: &std::path::Path,
        device_id: uuid::Uuid,
    ) -> bool {
        let members_dir = vault_path.join(baluard_core::vault::members::MEMBERS_DIR);
        if !members_dir.exists() {
            return true; // legacy personal vault: the founder manages
        }
        matches!(
            baluard_core::vault::members::member_role_for_device(vault_path, device_id),
            Some(baluard_core::vault::members::MemberRole::Owner)
                | Some(baluard_core::vault::members::MemberRole::Admin)
        )
    }

    pub(crate) async fn ensure_managing_device(
        vault_path: &std::path::Path,
        device_id: uuid::Uuid,
    ) -> Result<(), String> {
        if !Self::is_managing_device(vault_path, device_id).await {
            return Err("This change can only be made on a managing device.".into());
        }
        Ok(())
    }

    pub async fn settings_set(&self, payload: &str) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        Self::ensure_managing_device(self.vault_path.as_path(), handle.device_id).await?;

        let partial: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;

        let mut settings = handle.get_settings().map_err(|e| format!("{e}"))?;

        // Vault timeout policy token (e.g. "15m", "immediately", "on_app_exit").
        if let Some(v) = partial.get("vault_timeout") {
            settings.vault_timeout = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid vault_timeout: {e}"))?;
        }
        if let Some(v) = partial.get("theme") {
            settings.theme =
                serde_json::from_value(v.clone()).map_err(|e| format!("Invalid theme: {e}"))?;
        }
        if let Some(v) = partial.get("default_uri_match") {
            let s = v.as_str().ok_or("default_uri_match must be a string")?;
            settings.default_uri_match =
                Some(baluard_core::types::UriMatchStrategy::from_str_strict(s)?);
        }
        if let Some(v) = partial.get("fetch_favicons") {
            settings.fetch_favicons = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid fetch_favicons: {e}"))?;
        }
        if let Some(v) = partial.get("display_name") {
            settings.display_name = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid display_name: {e}"))?;
        }
        if let Some(v) = partial.get("subtitle") {
            settings.subtitle =
                serde_json::from_value(v.clone()).map_err(|e| format!("Invalid subtitle: {e}"))?;
        }
        if let Some(v) = partial.get("avatar_ext") {
            settings.avatar_ext = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid avatar_ext: {e}"))?;
            if let Some(ext) = &settings.avatar_ext
                && !avatar_ext_allowed(ext)
            {
                return Err("Unsupported avatar format".into());
            }
        }
        if let Some(v) = partial.get("custom_equivalent_domains") {
            settings.custom_equivalent_domains = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid custom_equivalent_domains: {e}"))?;
        }
        if let Some(v) = partial.get("suggest_app_logins") {
            settings.suggest_app_logins = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid suggest_app_logins: {e}"))?;
        }
        if let Some(v) = partial.get("trusted_app_packages") {
            settings.trusted_app_packages = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid trusted_app_packages: {e}"))?;
        }
        if let Some(v) = partial.get("rejected_app_packages") {
            settings.rejected_app_packages = serde_json::from_value(v.clone())
                .map_err(|e| format!("Invalid rejected_app_packages: {e}"))?;
        }
        if let Some(v) = partial.get("lang") {
            let lang = v.as_str().ok_or("lang must be a string")?;
            // Lands in git-tracked plaintext settings-pub.json: keep it a
            // plausible locale tag, not free-form text.
            if lang.len() > 16
                || !lang
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err("lang must be a short locale tag".into());
            }
            settings.lang = Some(lang.to_string());
            // Also persist to plaintext meta/locale for pre-unlock access
            handle.save_locale(lang).map_err(|e| format!("{e}"))?;
        }

        // Check if payload contains identity keys (even with null values for clearing)
        let partial_obj = partial.as_object();
        let has_identity_keys = partial_obj.is_some_and(|o| {
            o.contains_key("display_name")
                || o.contains_key("subtitle")
                || o.contains_key("avatar_ext")
        });

        if has_identity_keys {
            let profile = baluard_core::vault::manifest::UserProfile {
                display_name: settings.display_name.clone(),
                subtitle: settings.subtitle.clone(),
                avatar_ext: settings.avatar_ext.clone(),
            };
            // Strip identity from settings, save both
            settings.display_name = None;
            settings.subtitle = None;
            settings.avatar_ext = None;
            handle
                .save_settings(&settings)
                .map_err(|e| format!("{e}"))?;
            handle.save_profile(&profile).map_err(|e| format!("{e}"))?;
        } else {
            handle
                .save_settings(&settings)
                .map_err(|e| format!("{e}"))?;
        }
        if partial.get("vault_timeout").is_some() {
            let exempt =
                settings.vault_timeout == baluard_core::vault::manifest::VaultTimeout::OnAppExit;
            self.session_token_ttl_exempt
                .store(exempt, Ordering::Relaxed);
        }
        // A settings save is a tracked-content mutation: without the nudge
        // a passive device keeps the rewritten meta/settings.enc
        // uncommitted forever.
        self.autosync.nudge(handle.device_id.to_string()).await;
        Ok(())
    }

    /// Get avatar image as base64. Returns empty string if no avatar set.
    /// Reads avatar_ext from encrypted profile.enc.
    /// M1 fix: avatar is AES-256-GCM encrypted at meta/avatar.enc. On first
    /// read of a legacy plaintext meta/avatar.{ext}, migrates to encrypted
    /// storage and deletes the plaintext file.
    pub async fn avatar_get(&self) -> Result<String, String> {
        // Resolve the read job under a short lock: the byte I/O below runs
        // on a blocking worker, so no lock may span it. Both avatar keys
        // are extracted here because decrypt_avatar_blob's legacy-epoch
        // fallback needs the SGK key, not a handle.
        enum Job {
            Encrypted {
                path: std::path::PathBuf,
                key: Zeroizing<[u8; 32]>,
                legacy_key: Option<Zeroizing<[u8; 32]>>,
            },
            Legacy {
                path: std::path::PathBuf,
                ext: String,
                device_id: uuid::Uuid,
            },
        }
        let job = {
            let guard = self.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let ext = handle
                .load_profile()
                .ok()
                .and_then(|p| p.avatar_ext)
                .unwrap_or_default();
            if ext.is_empty() || !avatar_ext_allowed(&ext) {
                return Ok(String::new());
            }
            let enc_path = handle.path.join("meta").join("avatar.enc");
            let legacy_path = handle.path.join("meta").join(format!("avatar.{ext}"));
            if enc_path.exists() {
                let key = handle
                    .derive_avatar_key()
                    .map_err(|e| format!("avatar key: {e}"))?;
                let legacy_key = handle
                    .unlocked()
                    .sgk()
                    .ok()
                    .map(|sgk| sgk.derive_avatar_key(sgk.epoch()));
                Job::Encrypted {
                    path: enc_path,
                    key,
                    legacy_key,
                }
            } else if legacy_path.exists() {
                Job::Legacy {
                    path: legacy_path,
                    ext,
                    device_id: handle.device_id,
                }
            } else {
                return Ok(String::new());
            }
        };
        let managing = match &job {
            Job::Encrypted { .. } => true,
            Job::Legacy { device_id, .. } => {
                Self::is_managing_device(self.vault_path.as_path(), *device_id).await
            }
        };
        // The read itself is the slow part and stays off the lock; the
        // migration write-back commits under the write lock below.
        type AvatarRead = (String, Option<(Vec<u8>, String)>);
        let (encoded, migration) =
            tokio::task::spawn_blocking(move || -> Result<AvatarRead, String> {
                match job {
                    Job::Encrypted {
                        path,
                        key,
                        legacy_key,
                    } => {
                        let blob = std::fs::read(&path).map_err(|e| format!("read avatar: {e}"))?;
                        let bytes = match baluard_core::vault::avatar::decrypt_avatar(&key, &blob) {
                            Ok(bytes) => bytes,
                            Err(_) => match legacy_key {
                                Some(legacy_key) => {
                                    baluard_core::vault::avatar::decrypt_avatar(&legacy_key, &blob)
                                        .map_err(|_| "avatar could not be decrypted".to_string())?
                                }
                                None => return Err("avatar could not be decrypted".into()),
                            },
                        };
                        Ok((
                            base64::engine::general_purpose::STANDARD.encode(&bytes),
                            None,
                        ))
                    }
                    Job::Legacy { path, ext, .. } => {
                        let data = std::fs::read(&path).map_err(|e| format!("read avatar: {e}"))?;
                        let encoded = base64::engine::general_purpose::STANDARD.encode(&data);
                        // The migration writes git-tracked meta; a member device
                        // reads the legacy bytes without migrating (the admin
                        // migrates).
                        if managing {
                            Ok((encoded, Some((data, ext))))
                        } else {
                            Ok((encoded, None))
                        }
                    }
                }
            })
            .await
            .map_err(|e| format!("avatar task: {e}"))??;

        if let Some((data, ext)) = migration {
            let guard = self.inner.write().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if handle.is_unlocked() {
                let enc_path = self.vault_path.join("meta").join("avatar.enc");
                let legacy_path = self.vault_path.join("meta").join(format!("avatar.{ext}"));
                // A removal or a concurrent set may have consumed the legacy
                // file while the bytes were in flight; whichever deleted it
                // owns the outcome, so migrate only if it still exists. The
                // key derives here so a rotation during the read is honored.
                if legacy_path.exists() {
                    let fresh_key = handle
                        .derive_avatar_key()
                        .map_err(|e| format!("avatar key: {e}"))?;
                    let blob = baluard_core::vault::avatar::encrypt_avatar(&fresh_key, &data)
                        .map_err(|e| format!("{e}"))?;
                    baluard_core::vault::write_vault_file(&enc_path, &blob)
                        .map_err(|e| format!("write avatar: {e}"))?;
                }
                let _ = std::fs::remove_file(&legacy_path);
            } else {
                log::warn!("avatar migration skipped: the vault locked mid-read");
            }
        }
        Ok(encoded)
    }

    /// Set avatar image from base64. Payload: JSON {"data": "<base64>", "ext": "png"}
    /// M1 fix: encrypts avatar with AES-256-GCM (key from SGK) and stores
    /// at meta/avatar.enc. Legacy plaintext meta/avatar.{ext} files are
    /// deleted on next set.
    pub async fn avatar_set(&self, payload: &str) -> Result<(), String> {
        let (vault_path, device_id) = {
            let guard = self.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            (handle.path.clone(), handle.device_id)
        };
        Self::ensure_managing_device(vault_path.as_path(), device_id).await?;
        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let b64 = v["data"].as_str().unwrap_or("");
        let ext_raw = v["ext"].as_str().unwrap_or("png");

        if b64.is_empty() {
            // Removals are fast unlinks; run them inside the commit lock
            // so a concurrent set cannot resurrect a removed file.
            let guard = self.inner.write().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let _ = std::fs::remove_file(vault_path.join("meta").join("avatar.enc"));
            // The removal owns the final profile: clean the legacy file for
            // whatever extension it currently records.
            let mut fresh = handle.load_profile().map_err(|e| format!("{e}"))?;
            if let Some(old_ext) = fresh.avatar_ext.as_ref() {
                let clean = old_ext.trim().to_lowercase();
                if matches!(clean.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp") {
                    let _ = std::fs::remove_file(
                        vault_path.join("meta").join(format!("avatar.{clean}")),
                    );
                }
            }
            fresh.avatar_ext = None;
            handle.save_profile(&fresh).map_err(|e| format!("{e}"))?;
            return Ok(());
        }

        // Validate extension to prevent path traversal
        let ext = ext_raw.trim().to_lowercase();
        if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "gif" | "webp") {
            return Err("Invalid avatar extension".into());
        }

        // Cap avatar size (~350KB base64 = ~256KB decoded)
        if b64.len() > 350_000 {
            return Err("Avatar too large (max 256KB)".into());
        }

        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| format!("base64 decode: {e}"))?;

        // Single commit under the write lock: encrypting is milliseconds
        // against the 256KB cap, and one section keeps the profile
        // read-modify-write atomic with the blob swap, so a rotation or a
        // concurrent settings write cannot land between key use and save.
        let guard = self.inner.write().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let key = handle
            .derive_avatar_key()
            .map_err(|e| format!("avatar key: {e}"))?;
        let blob = baluard_core::vault::avatar::encrypt_avatar(&key, &bytes)
            .map_err(|e| format!("{e}"))?;
        baluard_core::vault::write_vault_file(&vault_path.join("meta").join("avatar.enc"), &blob)
            .map_err(|e| format!("write avatar: {e}"))?;
        // Remove ALL whitelisted legacy plaintext avatar files so a stray
        // plaintext cannot survive an extension change.
        for legacy_ext in ["png", "jpg", "jpeg", "gif", "webp"] {
            let _ =
                std::fs::remove_file(vault_path.join("meta").join(format!("avatar.{legacy_ext}")));
        }
        let mut fresh = handle.load_profile().map_err(|e| format!("{e}"))?;
        fresh.avatar_ext = Some(ext);
        handle.save_profile(&fresh).map_err(|e| format!("{e}"))?;
        Ok(())
    }

    /// Save plaintext locale to meta/locale (readable before vault unlock).
    /// Payload: plain lang string (e.g. "es").
    pub async fn locale_save(&self, lang: &str) -> Result<(), String> {
        let guard = self.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        // Gated at every state: a pre-unlock member device writing
        // settings-pub.json would see the change committed by its first
        // post-unlock sync and wedge the space. Per-member language
        // preferences are a future local-store item.
        Self::ensure_managing_device(self.vault_path.as_path(), handle.device_id).await?;
        handle.save_locale(lang).map_err(|e| format!("{e}"))
    }

    /// True while this state is a contact's read-only kit view.
    pub fn is_contact_view(&self) -> bool {
        self.contact_view.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Get vault info (ID, device, state).
    pub async fn info(&self) -> Result<String, String> {
        let guard = self.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;

        let cipher_count = handle
            .ciphers()
            .list_cipher_ids()
            .map(|ids| ids.len())
            .unwrap_or(0);

        let json = serde_json::json!({
            "vault_id": handle.vault_id.to_string(),
            "device_id": handle.device_id.to_string(),
            "unlocked": handle.is_unlocked(),
            "cipher_count": cipher_count,
        });
        Ok(json.to_string())
    }

    /// Create a new vault at the configured vault_path.
    /// Input JSON: {"password": "...", "profile": "desktop_std"}
    /// Returns JSON with vault_id, device_id, recovery_phrase.
    pub async fn create_vault(&self, payload_json: &str) -> Result<String, String> {
        // Guard: refuse to overwrite an existing vault
        if self.vault_path.join("meta/kdf-params.json").exists() {
            return Err(
                "Vault already exists at this path. Delete it first if you want to recreate."
                    .into(),
            );
        }

        // Typed parse: the serde_json::Value tree this replaces held a
        // second password copy that dropped unwiped.
        #[derive(serde::Deserialize)]
        struct CreatePayload {
            #[serde(default)]
            password: Option<zeroize::Zeroizing<String>>,
            #[serde(default)]
            profile: Option<String>,
            #[serde(default)]
            name: Option<String>,
            #[serde(default)]
            slug: Option<String>,
            #[serde(default)]
            family: bool,
        }
        let v: CreatePayload =
            serde_json::from_str(payload_json).map_err(|e| format!("Invalid JSON: {e}"))?;
        // Message parity with the pre-typed parse: a missing or empty
        // password reads the same to callers.
        let password = match v.password {
            Some(p) if !p.is_empty() => p,
            _ => return Err("Missing 'password' field".to_string()),
        };

        let profile_str = v.profile.as_deref().unwrap_or("desktop_std");
        // Optional user-facing vault name (displayed in the switcher / login).\n        // Falls back to the slug downstream when absent.
        let vault_name = v.name.clone();
        let profile = match profile_str {
            "mobile_low" => baluard_core::types::KdfProfile::MobileLow,
            "desktop_std" => baluard_core::types::KdfProfile::DesktopStd,
            "desktop_high" => baluard_core::types::KdfProfile::DesktopHigh,
            _ => {
                return Err(format!(
                    "Unknown profile: {profile_str}. Use mobile_low, desktop_std, or desktop_high"
                ));
            }
        };

        // Run creation ceremony (CPU-heavy, no lock needed)
        // Pass the slug from the payload so the .baluard marker is written
        // at creation (marker write is gated on slug being set; without it
        // the vault is created but undetectable by discover_orphans / detach).
        let slug_for_marker = v.slug.clone().filter(|s| !s.is_empty());
        // Family-spaces section 13 step 6: create the vault AS a family
        // vault (purpose, Shared + Guardians, team shape, kit) in the
        // one transaction; the response carries the kit phrase.
        let family = v.family;
        let (handle, secrets) = baluard_core::vault::creation::VaultCreator::new(
            &self.vault_path,
            password.as_str(),
            "this-device",
        )
        .slug(slug_for_marker)
        .kdf_profile(profile)
        .profile(vault_name.clone(), None)
        .family(family)
        .execute()
        .map_err(|e| format!("Vault creation failed: {e}"))?;

        // password is a Zeroizing wrapper; it wipes on every exit path.

        let mut guard = self.inner.write().await;
        *guard = Some(handle);

        // R7-2: Generate session token for newly created vault
        let token = generate_session_token();
        let mut token_guard = self.session_token.write().await;
        *token_guard = Some(token.clone());
        self.session_token_generation.store(
            self.session_generation.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.session_token_created.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );
        self.touch_activity();
        let mut response = serde_json::json!({
            "vault_id": secrets.vault_id.to_string(),
            "device_id": secrets.device_id.to_string(),
            "recovery_phrase": secrets.recovery_phrase.phrase(),
            "trust_fingerprint": hex::encode(secrets.trust_fingerprint),
            "session_token": token,
            "vault_name": vault_name,
        });
        // The family kit phrase rides the creation response exactly
        // once; absent (not null) on personal vaults and resumed runs.
        if let Some(kit) = &secrets.kit_phrase {
            response["kit_phrase"] = serde_json::Value::String(kit.to_string());
        }
        Ok(response.to_string())
    }

    // ── R7-2: Session token management ──

    /// Verify a client-provided session token against the stored one.
    /// Uses constant-time comparison to prevent timing side channels.
    /// H6 fix: rejects expired tokens (default 4-hour TTL).
    pub async fn verify_session_token(&self, provided: &str) -> Result<(), String> {
        // H6: Check token expiry before comparison
        const SESSION_TOKEN_TTL_SECONDS: u64 = 4 * 3600; // 4 hours
        let created = self.session_token_created.load(Ordering::Relaxed);
        if created > 0 && !self.session_token_ttl_exempt.load(Ordering::Relaxed) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now.saturating_sub(created) > SESSION_TOKEN_TTL_SECONDS {
                // Expired: clear token and reject
                *self.session_token.write().await = None;
                self.session_token_created.store(0, Ordering::Relaxed);
                self.session_token_generation.store(0, Ordering::Relaxed);
                return Err("Session token expired. Re-unlock the vault.".into());
            }
        }

        // P1c: generation check. A token minted at generation G is only
        // valid while the vault is still at generation G. `lock()` bumps
        // the generation, so a stale token dies here even if a code path
        // ever forgets the explicit clear (defense in depth).
        if self.session_token_generation.load(Ordering::Relaxed)
            != self.session_generation.load(Ordering::Relaxed)
        {
            // Stale generation: the token is dead; clear the residue.
            *self.session_token.write().await = None;
            self.session_token_created.store(0, Ordering::Relaxed);
            self.session_token_generation.store(0, Ordering::Relaxed);
            return Err("Vault was locked and re-unlocked. Re-unlock required.".into());
        }

        let guard = self.session_token.read().await;
        match *guard {
            Some(ref stored)
                if crate::crypto::constant_time_eq(provided.as_bytes(), stored.as_bytes()) =>
            {
                // Sliding renewal on AUTHENTICATED activity: the token
                // lives 4h of inactivity (matching the activity-based
                // auto-lock). Renewing before the compare would let any
                // request — even a wrong token — hold the session open.
                let created = self.session_token_created.load(Ordering::Relaxed);
                if created > 0 {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    if now.saturating_sub(created) > SESSION_TOKEN_TTL_SECONDS / 2 {
                        self.session_token_created.store(now, Ordering::Relaxed);
                    }
                }
                Ok(())
            }
            Some(_) => Err(format!(
                "{}. Re-unlock the vault.",
                baluard_core::SESSION_TOKEN_INVALID
            )),
            None => Err("Vault is locked. Unlock first.".into()),
        }
    }

    /// Get the current session token (for embedding in unlock/create responses).
    pub async fn get_session_token(&self) -> Option<String> {
        self.session_token.read().await.clone()
    }

    /// Test-only: mint a session token exactly like the unlock paths do
    /// (token + creation time + current generation stamp), without needing
    /// a real unlocked vault. Lets host-level tests exercise the P1c
    /// chokepoint cascade.
    #[cfg(test)]
    pub(crate) async fn test_mint_session_token(&self, token: &str) {
        *self.session_token.write().await = Some(token.to_string());
        self.session_token_generation.store(
            self.session_generation.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        self.session_token_created.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            Ordering::Relaxed,
        );
    }
}

/// Shared vault state type.
pub type SharedVaultState = Arc<VaultState>;

/// Serialize a decrypted cipher to JSON, matching the format returned by `get_cipher`.
/// The nested kind mirrors the encrypted envelope shape, so it carries
/// the passkey key material the flat fields above deliberately omit;
/// strip it before the value crosses IPC.
/// Extensions the avatar file may carry. Enforced on every path that
/// turns `avatar_ext` into a filename: the value rides in profile.enc
/// (Space-admin writable) and an unvalidated join would give a crafted
/// extension a `..` path on platforms that normalize lexically.
fn avatar_ext_allowed(ext: &str) -> bool {
    matches!(ext, "png" | "jpg" | "jpeg" | "gif" | "webp")
}

/// R7-2: Generate a cryptographically random session token (32 bytes hex = 64 chars).
fn generate_session_token() -> String {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).expect("os entropy");
    hex::encode(buf)
}

/// Commit-label identity for sync writes that may run while the handle is
/// absent (conflict verdicts): first device id from the on-disk registry.
/// C5: identity is the device UUID — display names are stripped from the
/// git-tracked devices.json and live encrypted in settings.enc.
pub(crate) fn registry_device_id(vault_path: &std::path::Path) -> String {
    // Per-clone identity (meta/device-id first): a HashMap-order roster
    // scan can pick another device and mis-sign conflict commits.
    baluard_core::vault::device_privkey::local_device_id(vault_path)
}

/// App-to-web matching context for a fill target (path B). Some(_) only
/// when the setting is on AND the target is `androidapp://<package>`:
/// trusted/rejected registrable domains for that package plus the
/// package-derived candidates. Everything else (web targets, setting off)
/// yields None and autofill behaves exactly as before.
pub(crate) fn app_match_context(
    settings: Option<&baluard_core::vault::manifest::VaultSettings>,
    target: &str,
) -> Option<AppMatchContext> {
    // Absent settings behave like present-but-unset: a vault whose
    // settings object cannot be read keeps the on default rather than
    // silently losing the whole pathway.
    let default_settings = baluard_core::vault::manifest::VaultSettings::default();
    let s = settings.unwrap_or(&default_settings);
    // Absent means on: the per-(package, domain) trust prompt is the consent
    // gate, so the toggle only silences the pathway.
    if !s.suggest_app_logins.unwrap_or(true) {
        return None;
    }
    let pkg = target.trim().to_ascii_lowercase();
    let pkg = pkg.strip_prefix("androidapp://")?;
    if pkg.is_empty() {
        return None;
    }
    let trusted: Vec<String> = s
        .trusted_app_packages
        .iter()
        .flatten()
        .filter(|t| t.package == pkg)
        .map(|t| t.domain.clone())
        .collect();
    let rejected: Vec<String> = s
        .rejected_app_packages
        .iter()
        .flatten()
        .filter(|t| t.package == pkg)
        .map(|t| t.domain.clone())
        .collect();
    let candidates = baluard_core::types::app_domain_candidates(pkg);
    Some(AppMatchContext {
        trusted,
        rejected,
        candidates,
    })
}

pub(crate) struct AppMatchContext {
    pub(crate) trusted: Vec<String>,
    pub(crate) rejected: Vec<String>,
    pub(crate) candidates: Vec<String>,
}

#[cfg(test)]
mod favicon_tests {

    /// Pins the conflict-gate predicate: an out-of-range schema integer
    /// (the strict reader clamps 5000000000 into ItemSchemaTooNew) must
    /// refuse typed merge work exactly like a plain newer schema, not
    /// fall through to the decrypt path and surface as a decode error.
    #[test]
    fn schema_gate_blocks_out_of_range_integers() {
        use super::schema_blocks_typed_merge;
        use baluard_core::BaluardError;
        use baluard_core::error::VaultError;

        let current = Ok::<u32, BaluardError>(baluard_core::types::ITEM_SCHEMA_VERSION);
        assert!(!schema_blocks_typed_merge(&current));

        let newer = Ok::<u32, BaluardError>(baluard_core::types::ITEM_SCHEMA_VERSION + 1);
        assert!(schema_blocks_typed_merge(&newer));

        let clamped =
            Err::<u32, BaluardError>(BaluardError::Vault(VaultError::ItemSchemaTooNew(u32::MAX)));
        assert!(
            schema_blocks_typed_merge(&clamped),
            "out-of-range schema must refuse typed merge, not decode-error"
        );

        let other =
            Err::<u32, BaluardError>(BaluardError::Vault(VaultError::Corrupt("damaged".into())));
        assert!(!schema_blocks_typed_merge(&other));
    }
}

#[cfg(test)]
mod avatar_ext_tests {
    #[test]
    fn avatar_ext_whitelist_rejects_traversal() {
        assert!(super::avatar_ext_allowed("png"));
        assert!(super::avatar_ext_allowed("webp"));
        for bad in ["x/../../../target", "..", "", "PNG", "a/b"] {
            assert!(!super::avatar_ext_allowed(bad), "{bad}");
        }
    }
}

#[cfg(test)]
mod uv_verification_tests {
    use super::VaultState;
    use std::sync::atomic::Ordering;

    fn new_state() -> (tempfile::TempDir, VaultState) {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        (dir, state)
    }

    /// A user-verification claim with no observed proof fails closed.
    #[tokio::test]
    async fn uv_claim_refused_without_a_stamp() {
        let (_dir, state) = new_state();
        assert!(!state.auth().uv_verification_fresh());
        let err = state
            .auth()
            .uv_bridge_claim_allowed(true)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("passkey:uv-required"),
            "got: {err}"
        );
        assert!(state.auth().uv_bridge_claim_allowed(false).await.is_ok());
    }

    #[tokio::test]
    async fn fresh_stamp_honors_the_claim() {
        let (_dir, state) = new_state();
        state.auth().stamp_uv_verification();
        assert!(state.auth().uv_verification_fresh());
        assert!(state.auth().uv_bridge_claim_allowed(true).await.is_ok());
    }

    /// The TTL edge is exclusive: a stamp exactly TTL old is stale.
    #[tokio::test]
    async fn stamp_at_or_past_the_ttl_refuses() {
        let (_dir, state) = new_state();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        state
            .uv_verified_at
            .store(now - super::UV_VERIFICATION_TTL_SECONDS, Ordering::Relaxed);
        assert!(!state.auth().uv_verification_fresh());
        assert!(state.auth().uv_bridge_claim_allowed(true).await.is_err());
    }

    #[tokio::test]
    async fn lock_clears_the_stamp() {
        let (_dir, state) = new_state();
        state.auth().stamp_uv_verification();
        let _ = state.lock().await;
        assert!(!state.auth().uv_verification_fresh());
    }
}

#[cfg(test)]
mod session_token_tests {
    use super::VaultState;
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    /// P1c: a fresh state has no token; verify fails closed with the
    /// locked-vault message.
    #[tokio::test]
    async fn verify_fails_closed_when_no_token() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        let err = state.verify_session_token("whatever").await.unwrap_err();
        assert!(err.contains("locked"), "got: {err}");
    }

    /// P1c: lock() bumps the generation. A token re-injected at the OLD
    /// generation is dead even though the explicit clear was bypassed —
    /// the defense-in-depth property of the chokepoint cascade.
    #[tokio::test]
    async fn lock_generation_kills_stale_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        let gen0 = state.session_generation.load(Ordering::Relaxed);

        state.test_mint_session_token("token-g0").await;
        state.verify_session_token("token-g0").await.unwrap();

        state.lock().await.unwrap();
        assert_eq!(
            state.session_generation.load(Ordering::Relaxed),
            gen0 + 1,
            "lock must bump the generation"
        );
        // Normal path: lock cleared the token.
        assert!(state.verify_session_token("token-g0").await.is_err());

        // Bug-class simulation: a future lock path forgets the clear and
        // the old token resurfaces. Generation mismatch must kill it.
        *state.session_token.write().await = Some("token-g0".to_string());
        let err = state.verify_session_token("token-g0").await.unwrap_err();
        assert!(
            err.contains("locked and re-unlocked"),
            "stale-generation token must be rejected: {err}"
        );
        // The residue was cleared by the check itself.
        assert!(state.session_token.read().await.is_none());
    }

    /// P1c: a token minted at the CURRENT generation verifies; the same
    /// string minted at a different generation does not.
    #[tokio::test]
    async fn remint_at_current_generation_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());

        state.test_mint_session_token("tok-a").await;
        state.verify_session_token("tok-a").await.unwrap();

        state.lock().await.unwrap();
        state.test_mint_session_token("tok-b").await;
        state.verify_session_token("tok-b").await.unwrap();
        assert!(state.verify_session_token("tok-a").await.is_err());

        // A second lock invalidates tok-b too (monotonic cascade).
        state.lock().await.unwrap();
        assert!(state.verify_session_token("tok-b").await.is_err());
    }

    /// P1c plan rule: the lock cascade must NEVER await the sync
    /// cycle_lock (it is held across 60s network spawn_blocking calls
    /// whose timeouts do not cancel the blocking task). Holding
    /// cycle_lock must not delay lock().
    #[tokio::test]
    async fn lock_does_not_await_cycle_lock() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());

        let cycle = state.autosync.cycle_lock_guard().await;
        let locked = tokio::time::timeout(Duration::from_secs(2), state.lock()).await;
        drop(cycle);
        assert!(
            locked.is_ok(),
            "lock() deadlocked behind cycle_lock — the chokepoint must not await it"
        );
        locked.unwrap().unwrap();
    }

    /// P1c regression: the REAL mint paths (create_vault, unlock) must
    /// stamp the mint generation. Without the stamps, the first
    /// token-gated call after a re-unlock wipes the session (review finding:
    /// "locked out on the very first request after re-unlocking"). Runs
    /// hermetically under BALUARD_DISABLE_KEYRING=1 (just test); skips
    /// elsewhere to avoid a headless keyring probe hang.
    #[tokio::test]
    async fn real_unlock_mints_generation_stamped_token() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"test-pass-123","profile":"mobile_low"}"#)
            .await
            .unwrap();

        // Creation mint is stamped: the echoed token verifies.
        let tok = state.get_session_token().await.unwrap();
        state.verify_session_token(&tok).await.unwrap();

        state.lock().await.unwrap();
        assert!(state.verify_session_token(&tok).await.is_err());

        // Re-unlock via the REAL master-password path; the new token must
        // verify on the first gated call (this is exactly what unstamped
        // mint sites broke).
        let state = std::sync::Arc::new(state);
        state.unlock("test-pass-123").await.unwrap();
        let tok2 = state.get_session_token().await.unwrap();
        assert_ne!(tok, tok2, "re-unlock must mint a fresh token");
        state.verify_session_token(&tok2).await.unwrap();
    }

    #[tokio::test]
    async fn activity_timer_initialized_on_unlock_and_cleared_on_lock() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(r#"{"password":"test-pass-123","profile":"mobile_low"}"#)
            .await
            .unwrap();
        assert!(
            state.last_activity.load(Ordering::Relaxed) > 0,
            "create_vault/unlock must initialize last_activity so idle auto-lock can fire"
        );

        state.lock().await.unwrap();
        assert_eq!(
            state.last_activity.load(Ordering::Relaxed),
            0,
            "lock must reset last_activity to 0"
        );

        state.unlock("test-pass-123").await.unwrap();
        assert!(
            state.last_activity.load(Ordering::Relaxed) > 0,
            "unlock must initialize last_activity"
        );

        // Backdate last_activity past a 1m timeout without any route_request call.
        state
            .settings_set(r#"{"vault_timeout":"1m"}"#)
            .await
            .unwrap();
        let old = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 120;
        state.last_activity.store(old, Ordering::Relaxed);
        assert!(
            state.should_auto_lock().await,
            "unlocked vault left idle must trigger should_auto_lock"
        );

        state.mint_session_token().await;
        assert!(
            state.last_activity.load(Ordering::Relaxed) > old,
            "mint_session_token must refresh last_activity"
        );
    }

    /// H6 carve-out: the wall-clock session-token TTL must never override
    /// the OnAppExit timeout policy. The TTL slid only on authenticated
    /// requests, so a hidden window (tray hide, macOS AppNap) issued none
    /// and the token aged to death in wall-clock time: the reopen poll
    /// returned "Session token expired" and the desktop force-locked a
    /// vault whose policy promised no idle cap (Mac incident 2026-11-09:
    /// unlock 13:09, hidden window, reopen 17:09). OnAppExit tokens live
    /// until the vault locks or the daemon dies; every other policy keeps
    /// the TTL as its backstop.
    #[tokio::test]
    async fn session_token_ttl_yields_to_on_app_exit() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        use baluard_core::vault::manifest::VaultTimeout;
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"test-pass-123","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let tok = state.get_session_token().await.unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let stale = now - (4 * 3600 + 60);

        // OnAppExit: four hours of hidden-window silence must NOT expire.
        state
            .settings_set(r#"{"vault_timeout":"on_app_exit"}"#)
            .await
            .unwrap();
        assert_eq!(state.timeout_policy().await, VaultTimeout::OnAppExit);
        state.session_token_created.store(stale, Ordering::Relaxed);
        state.verify_session_token(&tok).await.unwrap();

        // The unlock path re-derives the flag too (this is the branch that
        // briefly deadlocked during development): lock kills the token,
        // unlock mints a fresh one from the OnAppExit policy, and the
        // backdated token must still verify.
        state.lock().await.unwrap();
        assert!(state.verify_session_token(&tok).await.is_err());
        let state = std::sync::Arc::new(state);
        state.unlock("test-pass-123").await.unwrap();
        let tok2 = state.get_session_token().await.unwrap();
        state.session_token_created.store(stale, Ordering::Relaxed);
        state.verify_session_token(&tok2).await.unwrap();

        // Every other policy keeps the TTL as the belt-and-suspenders backstop.
        state
            .settings_set(r#"{"vault_timeout":"15m"}"#)
            .await
            .unwrap();
        state.session_token_created.store(stale, Ordering::Relaxed);
        let err = state.verify_session_token(&tok).await.unwrap_err();
        assert_eq!(err, "Session token expired. Re-unlock the vault.");
    }

    /// Regression: a settings save is a tracked-content mutation. It must
    /// arm the autosync push debounce, or a passive device keeps the
    /// rewritten meta/settings.enc uncommitted forever.
    #[tokio::test]
    async fn settings_set_arms_the_autosync_push_debounce() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"t3st-v4ult","profile":"mobile_low"}"#)
            .await
            .unwrap();
        state
            .autosync
            .activate("test-device".to_string(), None, None)
            .await;
        state
            .settings_set(r#"{"vault_timeout":"15m"}"#)
            .await
            .unwrap();
        let s = state.autosync.status().await;
        assert_eq!(
            s.state,
            crate::autosync::AutoSyncState::Dirty,
            "a settings save must arm the push debounce"
        );
        assert!(s.pending >= 1, "the debounce must carry the settings push");
        state.autosync.deactivate().await;
    }
}

#[cfg(test)]
mod activate_autosync_tests {
    use super::VaultState;

    const PASSWORD: &str = "correct horse battery";

    /// The guided-resolution contract: once `attach_status` classifies a
    /// line rewrite this device has not resolved, entry writes refuse
    /// with the typed message, and only `attach_resolve` (pull, discard
    /// stale copies, ack) releases the lock. The rewrite is planted by
    /// hand: a line tip parented on the vault root (so it reads
    /// rewritten, not foreign) beside an unreachable acked tip.
    #[tokio::test]
    async fn pending_line_rewrite_locks_writes_until_resolve() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;
        let vault_id = {
            let g = state.inner.read().await;
            g.as_ref().unwrap().vault_id
        };
        let bare = tempfile::tempdir().unwrap();
        attach_bare_remote(dir.path(), bare.path());

        // Publish existing main, so the resolution pull is clean.
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }

        // Plant the rewritten line tip: parented on main's head, so its
        // root of history is this vault's root (rewritten, not foreign).
        let planted_tip = {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let tb = repo.treebuilder(None).unwrap();
            let tree_id = tb.write().unwrap();
            let sig = git2::Signature::now("t", "t@example").unwrap();
            let parent = repo
                .revparse_single("main")
                .unwrap()
                .peel_to_commit()
                .unwrap();
            repo.commit(
                None,
                &sig,
                &sig,
                "planted line tip",
                &repo.find_tree(tree_id).unwrap(),
                &[&parent],
            )
            .unwrap()
            .to_string()
        };
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let mut remote = repo.find_remote("origin").unwrap();
            let spec = format!("+{planted_tip}:refs/notes/baluard-attachments");
            remote.push(&[spec.as_str()], None).unwrap();
        }
        // The ack points at a well-formed but unreachable git oid, so
        // descent from it cannot be proven: rewritten (a malformed ack
        // would degrade to first contact and adopt silently).
        let ack_dir = dir.path().join("attachment-line");
        std::fs::create_dir_all(&ack_dir).unwrap();
        std::fs::write(
            ack_dir.join(format!("{vault_id}.json")),
            format!(r#"{{"tip":"{}"}}"#, "f".repeat(40)),
        )
        .unwrap();

        // The status classifies the rewrite and arms the lock.
        let status = state.devices().attach_status("{}").await.unwrap();
        assert!(status.contains("\"rewritten\":true"), "status: {status}");

        // Writes refuse with the typed message.
        let err = state
            .ciphers()
            .add_cipher(r#"{"name":"Bank","kind":{"type":"login","data":{"username":"u"}}}"#)
            .await
            .unwrap_err();
        assert!(
            err.contains("Get the latest updates before making changes"),
            "refusal: {err}"
        );

        // The resolution pulls, acks, and releases the lock.
        let resolved = state.devices().attach_resolve("{}").await.unwrap();
        assert!(resolved.contains("\"discarded\":"), "resolve: {resolved}");

        // Writes work again, and the status is clean.
        state
            .ciphers()
            .add_cipher(r#"{"name":"Bank","kind":{"type":"login","data":{"username":"u"}}}"#)
            .await
            .unwrap();
        let status = state.devices().attach_status("{}").await.unwrap();
        assert!(
            status.contains("\"rewritten\":false"),
            "post-resolve status: {status}"
        );
    }

    async fn unlocked_state(dir: &tempfile::TempDir) -> VaultState {
        let state = VaultState::new(dir.path().to_path_buf());
        let payload =
            serde_json::json!({ "password": PASSWORD, "profile": "mobile_low" }).to_string();
        state.create_vault(&payload).await.unwrap();
        state
    }

    fn attach_bare_remote(vault: &std::path::Path, bare: &std::path::Path) {
        git2::Repository::init_opts(
            bare,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        git2::Repository::open(vault)
            .unwrap()
            .remote("origin", bare.to_str().unwrap())
            .unwrap();
    }

    #[test]
    fn keep_pins_refuse_an_empty_pin_whose_file_is_missing() {
        // The old-build hazard: metadata re-serialized without the pin for
        // a blob that lives only on the line. Compacting would prune the
        // only copy, so the builder refuses instead of guessing.
        let dir = tempfile::tempdir().unwrap();
        let cipher_id = uuid::Uuid::new_v4();
        let meta = baluard_core::vault::attachment::AttachmentMeta {
            id: uuid::Uuid::new_v4().to_string(),
            filename: "f.bin".into(),
            size: 3,
            encrypted_size: 4096,
            mime_type: "application/octet-stream".into(),
            created_at: 0,
            blob_sha256: String::new(),
        };
        let err = super::compact_keep_pins(&[(cipher_id, vec![meta])], dir.path()).unwrap_err();
        assert!(err.contains("older app version"), "{err}");
    }

    #[test]
    fn keep_pins_treat_an_empty_pin_with_a_local_file_as_grandfathered() {
        let dir = tempfile::tempdir().unwrap();
        let cipher_id = uuid::Uuid::new_v4();
        let att_dir = dir
            .path()
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments");
        std::fs::create_dir_all(&att_dir).unwrap();
        let legacy = baluard_core::vault::attachment::AttachmentMeta {
            id: uuid::Uuid::new_v4().to_string(),
            filename: "legacy.bin".into(),
            size: 19,
            encrypted_size: 4096,
            mime_type: "application/octet-stream".into(),
            created_at: 0,
            blob_sha256: String::new(),
        };
        // The grandfathered blob's file is named by its attachment id.
        std::fs::write(
            att_dir.join(format!("{}.enc", legacy.id)),
            b"tracked legacy blob",
        )
        .unwrap();
        let pinned = baluard_core::vault::attachment::AttachmentMeta {
            id: uuid::Uuid::new_v4().to_string(),
            filename: "new.bin".into(),
            size: 3,
            encrypted_size: 4096,
            mime_type: "application/octet-stream".into(),
            created_at: 0,
            blob_sha256: "ab".repeat(32),
        };
        let keep =
            super::compact_keep_pins(&[(cipher_id, vec![legacy, pinned])], dir.path()).unwrap();
        // The grandfathered blob contributes its CONTENT hash: another
        // device's worktree scan may have published it to the line under
        // that pin, and omitting it here would reclaim a live blob.
        let legacy_hash = baluard_core::vault::attachment::blob_sha256(b"tracked legacy blob");
        assert_eq!(
            keep,
            std::iter::once("ab".repeat(32))
                .chain(std::iter::once(legacy_hash))
                .collect::<std::collections::HashSet<_>>()
        );
    }

    /// lock() keeps the handle while zeroizing its keys, so an auto-lock
    /// racing the post-unlock arm must not start a seal-less coordinator:
    /// activate() reads the device id from any present handle, and once
    /// active the is_active early-return keeps it forever.
    #[tokio::test]
    async fn arming_refuses_a_locked_handle_even_with_a_remote() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        state.lock().await.unwrap();
        state.sync().activate_autosync_after_remote().await;
        assert!(
            !state.autosync.is_active().await,
            "a locked handle must never arm the coordinator"
        );
    }

    /// Pins the main-app KEK sequence end to end at the Rust seam: the lean
    /// KEK unlock landing skips the unlock-time sync tail, so the explicit
    /// activate call is what arms a remote-bearing vault.
    #[tokio::test]
    async fn kek_unlock_then_activate_arms_a_remote_vault() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        let kdf_json = std::fs::read_to_string(dir.path().join("meta/kdf-params.json")).unwrap();
        let params = baluard_core::crypto::kdf::parse_kdf_params(&kdf_json).unwrap();
        let kek = baluard_core::crypto::kdf::derive_kek(PASSWORD, &params).unwrap();
        state.lock().await.unwrap();
        state.auth().unlock_with_kek(&kek, true).await.unwrap();
        state.sync().activate_autosync_after_remote().await;
        assert!(
            state.autosync.is_active().await,
            "the KEK path plus the explicit activate call must arm sync"
        );
    }

    /// The FFI pull report must carry the real failure text, or the mobile
    /// toast can never say why a sync failed (2026-11-13 phone incident:
    /// every pull died with only a bare "error" tag). A vault whose git
    /// directory vanished makes open_repo fail through the generic error
    /// arm, exercising the detail capture end to end.
    #[tokio::test]
    async fn pull_error_carries_a_detail_message() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        state.sync().activate_autosync_after_remote().await;
        assert!(state.autosync.is_active().await);

        std::fs::remove_dir_all(dir.path().join(".git")).unwrap();

        let (report, detail) = state
            .autosync
            .pull_now_detailed("test-device".to_string())
            .await;
        assert_eq!(report, crate::autosync::PullReport::Error);
        let d = detail.expect("an error pull must carry a detail message");
        assert!(
            d.to_lowercase().contains("git") || d.len() > 8,
            "detail should carry the real failure text, got: {d}"
        );
    }

    #[tokio::test]
    async fn free_tier_disallows_auto_sync_but_allows_manual_sync_now() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let _ = repo.branch("main", &head, true);
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }
        state.lock().await.unwrap();

        state.sync().set_autosync_allowed(false).await;
        state.unlock(PASSWORD).await.unwrap();

        assert!(
            state.autosync.is_active().await,
            "remote-bearing vault must stay active for status and manual sync"
        );
        state.autosync.nudge("test-device".to_string()).await;
        let status = state.autosync.status().await;
        assert_eq!(
            status.pending, 0,
            "automatic mutation nudge must no-op when autosync is disallowed"
        );

        let report = state.sync().sync_now().await.unwrap();
        assert_ne!(
            report,
            crate::autosync::PullReport::Idle,
            "manual sync_now must execute rather than short-circuiting as Idle"
        );
    }
}

#[cfg(feature = "p2p")]
#[cfg(test)]
mod p2p_enable_tests {
    use super::VaultState;
    use std::str::FromStr;
    use std::sync::Arc;

    const PASSWORD: &str = "correct horse battery";

    async fn unlocked_state(dir: &tempfile::TempDir) -> Arc<VaultState> {
        let state = VaultState::new(dir.path().to_path_buf());
        let payload =
            serde_json::json!({ "password": PASSWORD, "profile": "mobile_low" }).to_string();
        state.create_vault(&payload).await.unwrap();
        Arc::new(state)
    }

    fn attach_bare_remote(vault: &std::path::Path, bare: &std::path::Path) {
        git2::Repository::init_opts(
            bare,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        git2::Repository::open(vault)
            .unwrap()
            .remote("origin", bare.to_str().unwrap())
            .unwrap();
    }

    /// p2p-nodeid-discovery: enable derives the endpoint seed per vault,
    /// publishes this device's NodeId into the encrypted settings map
    /// (ciphertext on any remote), and never reuses the roster signing
    /// pubkey as the NodeId. Re-enabling keeps the same NodeId.
    #[tokio::test]
    async fn p2p_enable_publishes_derived_node_id_into_encrypted_map() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let _ = repo.branch("main", &head, true);
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }

        let st = state.sync().p2p_enable().await.unwrap();
        assert!(st.running, "enable must leave the endpoint running");
        let node_id = st.node_id.expect("running endpoint reports its NodeId");

        // The map carries exactly this device's entry, ciphertext on disk.
        let g = state.inner.read().await;
        let handle = g.as_ref().unwrap();
        let map = handle.stored_p2p_node_ids().unwrap();
        drop(g);
        assert_eq!(map.len(), 1, "each device writes only its own entry");
        let published = map.values().next().unwrap();
        assert_eq!(
            iroh::NodeId::from_str(published).unwrap().to_string(),
            *published,
            "the published value must be a canonical NodeId string"
        );

        // The NodeId never equals the roster signing pubkey (decision 1).
        let pubkeys = crate::sync::active_roster_pubkeys(dir.path());
        assert!(!pubkeys.is_empty());
        let node_bytes = iroh::NodeId::from_str(published).unwrap();
        for k in &pubkeys {
            if let Ok(pk) = iroh::NodeId::from_bytes(k) {
                assert_ne!(
                    pk, node_bytes,
                    "the P2P NodeId must not leak the roster signing pubkey"
                );
            }
        }

        // Deterministic per (device, vault): disable + re-enable keeps it.
        state.sync().p2p_disable().await;
        let st2 = state.sync().p2p_enable().await.unwrap();
        assert_eq!(
            st2.node_id.as_deref(),
            Some(node_id.as_str()),
            "re-enabling must not rotate the per-vault NodeId"
        );
        state.sync().p2p_disable().await;
    }

    /// Mobile background and vault lock stop the endpoint without clearing
    /// the enabled flag, so a foreground/unlock must re-arm it.
    #[tokio::test]
    async fn p2p_resume_restarts_after_background_stop() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let _ = repo.branch("main", &head, true);
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }

        let st = state.sync().p2p_enable().await.unwrap();
        let node_id = st.node_id.expect("running endpoint reports its NodeId");

        // Simulate the mobile ON_STOP / vault-lock teardown.
        state.p2p.stop().await;
        let stopped = state.sync().p2p_status().await;
        assert!(!stopped.running);
        assert!(stopped.enabled, "stop must not clear the enabled flag");

        let resumed = state.sync().p2p_resume().await.unwrap();
        assert!(resumed.running, "resume must restart the endpoint");
        assert_eq!(
            resumed.node_id.as_deref(),
            Some(node_id.as_str()),
            "resume must not rotate the per-vault NodeId"
        );
        state.sync().p2p_disable().await;
    }

    /// Process-kill simulation: the persisted flag survives a fresh state
    /// instance, so the unlock tail must re-arm the endpoint (ADR 0123
    /// startup dial).
    #[tokio::test]
    async fn p2p_resume_after_process_restart_rearms_from_persisted_flag() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let _ = repo.branch("main", &head, true);
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }

        state.sync().p2p_enable().await.unwrap();
        drop(state);
        // A fresh VaultState + unlock models the process restart: the
        // in-memory enabled flag is gone, only the persisted flag remains.
        let state2 = VaultState::new(dir.path().to_path_buf());
        state2.unlock(PASSWORD).await.unwrap();
        let st = state2.sync().p2p_resume().await.unwrap();
        assert!(st.running, "unlock-tail resume must re-arm after a restart");
        state2.sync().p2p_disable().await;
    }

    /// After an explicit disable the enabled flag is cleared and resume
    /// must stay inert.
    #[tokio::test]
    async fn p2p_resume_is_inert_after_disable() {
        if !baluard_core::keyring_disabled() {
            eprintln!("skipping: set BALUARD_DISABLE_KEYRING=1 to run hermetically");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let bare = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir).await;
        attach_bare_remote(dir.path(), bare.path());
        {
            let repo = git2::Repository::open(dir.path()).unwrap();
            let head = repo.head().unwrap().peel_to_commit().unwrap();
            let _ = repo.branch("main", &head, true);
            let mut remote = repo.find_remote("origin").unwrap();
            remote
                .push(&["refs/heads/main:refs/heads/main"], None)
                .unwrap();
        }

        state.sync().p2p_enable().await.unwrap();
        state.sync().p2p_disable().await;
        let resumed = state.sync().p2p_resume().await.unwrap();
        assert!(
            !resumed.running,
            "resume must not resurrect a disabled endpoint"
        );
        assert!(!resumed.enabled);
    }
}

#[cfg(test)]
mod enroll_phrase_seal_tests {
    use super::VaultState;
    use baluard_core::vault::device_privkey::{PrivkeyFileKind, file_kind};
    use std::sync::Arc;

    const PASSWORD: &str = "correct horse battery";

    async fn vault_with_phrase(dir: &tempfile::TempDir) -> (Arc<VaultState>, String) {
        let state = VaultState::new(dir.path().to_path_buf());
        let payload =
            serde_json::json!({ "password": PASSWORD, "profile": "mobile_low" }).to_string();
        let created = state.create_vault(&payload).await.unwrap();
        let created: serde_json::Value = serde_json::from_str(&created).unwrap();
        let phrase = created["recovery_phrase"].as_str().unwrap().to_string();
        state.lock().await.unwrap();
        (Arc::new(state), phrase)
    }

    /// Phrase enrollment seals the fresh device key at birth: the private
    /// key never rests as plaintext on disk between enroll and the next
    /// unlock (the creation flow seals; enroll must not write plaintext).
    #[tokio::test]
    async fn enroll_with_phrase_seals_the_device_key_at_birth() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (state, phrase) = vault_with_phrase(&dir).await;

        state
            .devices()
            .enroll_with_recovery_phrase(&phrase, PASSWORD)
            .await
            .unwrap();

        let privkey_path = dir.path().join("meta/device-privkey.json");
        let raw = std::fs::read_to_string(&privkey_path).unwrap();
        assert!(
            !raw.contains("x25519_private"),
            "plaintext key material on disk: {raw}"
        );
        assert_eq!(file_kind(&privkey_path), PrivkeyFileKind::Sealed);
        // The sealed file opens under the password's devkey seal subkey.
        state.unlock(PASSWORD).await.unwrap();
    }

    /// The password is proven against the KEK canary BEFORE any enrollment
    /// write: a mistyped password must not mint a ghost device or disturb
    /// the vault (same guard as the providers join flow).
    #[tokio::test]
    async fn enroll_with_phrase_refuses_a_wrong_password_without_writes() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let (state, phrase) = vault_with_phrase(&dir).await;
        let roster_before = std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap();
        let privkey_before =
            std::fs::read_to_string(dir.path().join("meta/device-privkey.json")).unwrap();

        let err = state
            .devices()
            .enroll_with_recovery_phrase(&phrase, "not the password")
            .await
            .unwrap_err();
        assert!(err.contains("master password incorrect"), "err: {err}");
        assert_eq!(
            std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
            roster_before
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("meta/device-privkey.json")).unwrap(),
            privkey_before
        );
    }
}

/// D79: the desktop stops the daemon only after prepare_update reports
/// success, so a refused drain must leave the vault unlocked and a finished
/// cycle must drain-and-lock. The with_timeout variant keeps the refusal
/// test fast instead of waiting out the 30s production budget.
#[cfg(test)]
mod unlock_proof_tests {
    use super::*;

    const MASTER: &str = "unlock-proof-master-password";

    async fn unlocked_vault() -> (tempfile::TempDir, Arc<VaultState>) {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": MASTER, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(MASTER).await.unwrap();
        (dir, state)
    }

    // B1: while the vault is open, vault.unlock with an arbitrary
    // password used to return Ok and re-mint the session token with no
    // proof at all, handing the bearer capability to any same-user
    // caller. The short-circuit may skip the tail, never the proof.
    #[tokio::test]
    async fn unlock_on_an_open_vault_demands_the_master_password() {
        let (_dir, state) = unlocked_vault().await;
        let err = state
            .unlock("definitely-not-the-password")
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("master password incorrect"),
            "got: {err}"
        );
        state
            .unlock(MASTER)
            .await
            .expect("the real password still unlocks");
        assert!(state.get_session_token().await.is_some());
    }
}

#[cfg(test)]
mod prepare_update_tests {
    use super::*;
    use std::time::Duration;

    const MASTER: &str = "prepare-update-master-password";

    async fn unlocked_vault() -> (tempfile::TempDir, Arc<VaultState>) {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": MASTER, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(MASTER).await.unwrap();
        (dir, state)
    }

    #[tokio::test]
    async fn prepare_for_update_refuses_while_a_sync_cycle_is_in_flight() {
        let (_dir, state) = unlocked_vault().await;
        let cycle = state.autosync.cycle_lock_guard().await;
        let err = state
            .prepare_for_update_with_timeout(Duration::from_millis(200))
            .await
            .unwrap_err();
        assert!(err.contains("sync cycle is still running"), "got: {err}");
        assert!(state.is_unlocked().await, "a refused prepare must not lock");
        drop(cycle);
        state
            .prepare_for_update_with_timeout(Duration::from_secs(2))
            .await
            .expect("drains and locks once the cycle finishes");
        assert!(!state.is_unlocked().await);
    }
}

/// The avatar byte I/O must not hold the inner vault lock: a FIFO keeps
/// the blocking read alive for a known window and a probe taking the
/// write lock inside that window proves nothing else holds it.
/// Unix-only: named pipes.
#[cfg(all(test, unix))]
mod avatar_lock_tests {
    use super::VaultState;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    const MASTER: &str = "avatar-lock-pass-3";

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_io_does_not_hold_the_vault_lock() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": MASTER, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(MASTER).await.unwrap();
        {
            let guard = state.inner.write().await;
            let handle = guard.as_ref().expect("unlocked");
            let mut profile = handle.load_profile().unwrap_or_default();
            profile.avatar_ext = Some("png".into());
            handle.save_profile(&profile).unwrap();
        }

        let fifo = dir.path().join("meta").join("avatar.png");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");

        let (opened_tx, opened_rx) = std::sync::mpsc::channel::<()>();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel::<Instant>();
        let writer_fifo = fifo.clone();
        std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer_fifo)
                .unwrap();
            let _ = opened_tx.send(());
            std::thread::sleep(Duration::from_millis(400));
            use std::io::Write;
            let _ = f.write_all(b"fifo probe bytes");
            drop(f);
            let _ = closed_tx.send(Instant::now());
        });

        let getter_state = state.clone();
        let getter = tokio::spawn(async move { getter_state.avatar_get().await });

        // The FIFO only opens once avatar_get has entered the read, so a
        // lock acquired before the writer closes proves the lock is not
        // held across the blocked I/O.
        opened_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut acquired: Option<Instant> = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if state.inner.try_write().is_ok() {
                acquired = Some(Instant::now());
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let closed = closed_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let result = getter.await.unwrap();
        assert!(result.is_ok(), "avatar_get should complete: {result:?}");
        let acquired = acquired.expect("probe must acquire the lock while the avatar read blocks");
        assert!(
            acquired < closed,
            "avatar I/O held the vault lock across the blocked read"
        );
    }

    /// A removal that commits while a legacy read is in flight must win:
    /// the migration commit must not resurrect avatar.enc from bytes it
    /// read before the remove.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn avatar_remove_wins_over_an_inflight_migration() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": MASTER, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(MASTER).await.unwrap();
        {
            let guard = state.inner.write().await;
            let handle = guard.as_ref().expect("unlocked");
            let mut profile = handle.load_profile().unwrap_or_default();
            profile.avatar_ext = Some("png".into());
            handle.save_profile(&profile).unwrap();
        }

        let fifo = dir.path().join("meta").join("avatar.png");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");

        let (opened_tx, opened_rx) = std::sync::mpsc::channel::<()>();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();
        let writer_fifo = fifo.clone();
        std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&writer_fifo)
                .unwrap();
            let _ = opened_tx.send(());
            std::thread::sleep(Duration::from_millis(400));
            use std::io::Write;
            let _ = f.write_all(b"stale bytes");
            drop(f);
            let _ = closed_tx.send(());
        });

        let getter_state = state.clone();
        let getter = tokio::spawn(async move { getter_state.avatar_get().await });
        // The remove payload commits while the legacy bytes are still in
        // flight, so the migration commit races the removal.
        opened_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        state
            .avatar_set(&serde_json::json!({"data": "", "ext": "png"}).to_string())
            .await
            .unwrap();
        let result = getter.await.unwrap();
        assert!(result.is_ok(), "avatar_get should complete: {result:?}");
        closed_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let enc = dir.path().join("meta").join("avatar.enc");
        assert!(
            !enc.exists(),
            "a removed avatar must not be resurrected by the in-flight migration"
        );
        assert!(!fifo.exists(), "the legacy plaintext must stay removed");
        {
            let guard = state.inner.read().await;
            let handle = guard.as_ref().expect("unlocked");
            let profile = handle.load_profile().unwrap_or_default();
            assert_eq!(
                profile.avatar_ext, None,
                "the removal must own the final profile"
            );
        }
    }
}

#[cfg(test)]
mod pin_hw_escrow_tests {
    use super::VaultState;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const MASTER: &str = "pin-hw-master-pass-7";
    const PIN: &str = "246813";

    pub(super) static TEST_STORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Held for the whole test body, awaits included: the store is
    /// process-global and each #[tokio::test] runtime never takes this lock.
    pub(super) struct StoreGuard(#[allow(dead_code)] std::sync::MutexGuard<'static, ()>);

    impl StoreGuard {
        pub(super) fn hold() -> Self {
            Self(TEST_STORE_LOCK.lock().unwrap_or_else(|p| p.into_inner()))
        }
    }
    static TAP_OFF_WORKER: AtomicBool = AtomicBool::new(false);

    /// H5 red signal: a chip derive reached from inside `block_on` panics
    /// on a tokio worker (blocking-region guard) but succeeds on the
    /// blocking pool. The flag records which thread paid the tap.
    struct PinHwMock {
        probe_blocking_thread: bool,
    }

    impl baluard_core::hwkey::HardwareKeyStore for PinHwMock {
        fn backend_id(&self) -> &'static str {
            "mock"
        }

        fn probe(&self) -> baluard_core::hwkey::HwCapability {
            baluard_core::hwkey::HwCapability::Available {
                backend: "mock".into(),
            }
        }

        fn interaction(&self) -> baluard_core::hwkey::Interaction {
            baluard_core::hwkey::Interaction::PerUse
        }

        fn create_binding(
            &self,
            vault_id: uuid::Uuid,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::BindingInfo, baluard_core::error::BaluardError> {
            Ok(baluard_core::hwkey::BindingInfo {
                binding: baluard_core::hwkey::binding_tag(vault_id),
                attestation: None,
            })
        }

        fn derive_ephemeral(
            &self,
            binding: &str,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<
            (
                baluard_core::hwkey::Handshake,
                baluard_core::hwkey::SharedSecret,
            ),
            baluard_core::error::BaluardError,
        > {
            let mut secret = [0u8; 32];
            for (index, byte) in binding.bytes().chain([0x04, 0x02]).enumerate() {
                secret[index % 32] ^= byte;
            }
            Ok((
                baluard_core::hwkey::Handshake(vec![0x04, 0x02]),
                zeroize::Zeroizing::new(secret),
            ))
        }

        fn derive(
            &self,
            binding: &str,
            handshake: &baluard_core::hwkey::Handshake,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::SharedSecret, baluard_core::error::BaluardError> {
            // H5 red signal lives HERE: the reopen tap path. block_on
            // panics on a tokio worker (blocking-region guard) but works
            // on the blocking pool, so the flag records which thread paid
            // the tap.
            if self.probe_blocking_thread {
                let on_worker = std::panic::catch_unwind(|| {
                    tokio::runtime::Handle::current().block_on(async { 1u8 })
                })
                .is_err();
                TAP_OFF_WORKER.store(!on_worker, Ordering::SeqCst);
            }
            let mut secret = [0u8; 32];
            for (index, byte) in binding
                .bytes()
                .chain(handshake.0.iter().copied())
                .enumerate()
            {
                secret[index % 32] ^= byte;
            }
            Ok(zeroize::Zeroizing::new(secret))
        }

        fn delete_binding(&self, _: &str) -> Result<(), baluard_core::error::BaluardError> {
            Ok(())
        }
    }

    /// Drop-based kill-switch restore: the runtime suite runs under
    /// BALUARD_DISABLE_HWKEY, but the pin_unlock paths consult the hwkey
    /// registry and would skip the mock. Restores the env + clears the
    /// process-global store even when an assertion panics.
    pub(super) struct HwEnvGuard {
        old: Option<String>,
    }

    impl HwEnvGuard {
        pub(super) fn clear() -> Self {
            let old = std::env::var(baluard_core::hwkey::DISABLE_ENV).ok();
            // SAFETY: serialized by TEST_STORE_LOCK; sibling hw test
            // modules hold the same lock while touching the var.
            unsafe {
                std::env::remove_var(baluard_core::hwkey::DISABLE_ENV);
            }
            baluard_core::hwkey::uninstall();
            Self { old }
        }
    }

    /// Twin of HwEnvGuard for the keyring gate: a direct `cargo test`
    /// run (not via `just test`) lacks BALUARD_DISABLE_KEYRING, and
    /// core's keyring_disabled() then reads false for the runtime crate,
    /// so the pin paths reach the real Secret Service and block forever
    /// on an unlock prompt. Forces the hermetic posture for the module.
    pub(super) struct KeyringEnvGuard {
        old: Option<std::ffi::OsString>,
    }

    impl KeyringEnvGuard {
        pub(super) fn set() -> Self {
            let old = std::env::var_os("BALUARD_DISABLE_KEYRING");
            // SAFETY: env mutation is serialized by TEST_STORE_LOCK, held
            // for the whole test body (same discipline as HwEnvGuard).
            unsafe {
                std::env::set_var("BALUARD_DISABLE_KEYRING", "1");
            }
            Self { old }
        }
    }

    impl Drop for KeyringEnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.old {
                    Some(v) => std::env::set_var("BALUARD_DISABLE_KEYRING", v),
                    None => std::env::remove_var("BALUARD_DISABLE_KEYRING"),
                }
            }
        }
    }

    impl Drop for HwEnvGuard {
        fn drop(&mut self) {
            unsafe {
                match &self.old {
                    Some(v) => std::env::set_var(baluard_core::hwkey::DISABLE_ENV, v),
                    None => std::env::remove_var(baluard_core::hwkey::DISABLE_ENV),
                }
            }
            baluard_core::hwkey::uninstall();
        }
    }

    /// Unlocked vault with PIN escrow enabled and the device key sealed to
    /// the mock; returns locked, with the store UNINSTALLED so a plain
    /// `pin_unlock` hits the chip-gone path.
    async fn sealed_pin_vault(probe: bool) -> (tempfile::TempDir, Arc<VaultState>) {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": MASTER, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(MASTER).await.unwrap();
        state.auth().pin_enable(MASTER, PIN).await.unwrap();
        let (seal_key, vault_id, device_id, path) = {
            let guard = state.inner.read().await;
            let handle = guard.as_ref().expect("unlocked");
            (
                handle.unlocked().devkey_seal.clone(),
                handle.vault_id,
                handle.device_id,
                handle.path.clone(),
            )
        };
        // enable_hw_seal resolves a backend store; install the mock for
        // the seal, the caller decides what is plugged in afterwards.
        baluard_core::hwkey::install(Arc::new(PinHwMock {
            probe_blocking_thread: probe,
        }));
        baluard_core::vault::device_privkey::enable_hw_seal(
            &path.join("meta/device-privkey.json"),
            &seal_key,
            vault_id,
            Some(device_id),
            false,
            None,
        )
        .unwrap();
        state.lock().await.unwrap();
        // The caller decides what is "plugged in": strip the store so a
        // plain pin_unlock hits the chip-gone path.
        baluard_core::hwkey::uninstall();
        (dir, state)
    }

    /// H5: a correct PIN with the chip unplugged must NOT destroy the
    /// escrow — the PIN still holds, only the hardware is absent. The
    /// user retries with the key plugged in and unlocks without ever
    /// typing the master password.
    #[tokio::test]
    async fn pin_unlock_keeps_the_escrow_on_hardware_errors() {
        let _lock = StoreGuard::hold();
        let _env = HwEnvGuard::clear();
        let _keyring = KeyringEnvGuard::set();
        let (_dir, state) = sealed_pin_vault(false).await;

        // Chip gone: the unlock fails with the typed chip-unavailable
        // error (the PIN itself verified).
        let err = state.auth().pin_unlock(PIN).await.unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("chip is unavailable"),
            "expected the chip-unavailable copy, got: {msg}"
        );

        // The escrow must survive: PIN is still enabled.
        let s =
            serde_json::from_str::<serde_json::Value>(&state.auth().pin_status().await.unwrap())
                .unwrap();
        assert_eq!(
            s["enabled"], true,
            "hardware error destroyed the PIN escrow"
        );

        // Chip back: the same PIN unlocks, paying the tap.
        baluard_core::hwkey::install(Arc::new(PinHwMock {
            probe_blocking_thread: false,
        }));
        state
            .auth()
            .pin_unlock(PIN)
            .await
            .expect("PIN unlock after the key returns");
        assert!(state.is_unlocked().await);
    }

    /// H5: the tap wait must run on the blocking pool, not pin a tokio
    /// worker (spawn_blocking, like the password unlock path).
    #[tokio::test]
    async fn pin_unlock_tap_runs_off_the_runtime_worker() {
        let _lock = StoreGuard::hold();
        let _env = HwEnvGuard::clear();
        let _keyring = KeyringEnvGuard::set();
        TAP_OFF_WORKER.store(false, Ordering::SeqCst);
        let (_dir, state) = sealed_pin_vault(false).await;
        baluard_core::hwkey::install(Arc::new(PinHwMock {
            probe_blocking_thread: true,
        }));

        state
            .auth()
            .pin_unlock(PIN)
            .await
            .expect("PIN unlock with the chip present");

        assert!(
            TAP_OFF_WORKER.load(Ordering::SeqCst),
            "the chip derive ran on the async runtime worker"
        );
    }

    #[tokio::test]
    async fn password_rechecks_keep_the_live_signing_cache_without_tapping() {
        let _lock = StoreGuard::hold();
        let _env = HwEnvGuard::clear();
        let _keyring = KeyringEnvGuard::set();
        let (dir, state) = sealed_pin_vault(false).await;
        baluard_core::hwkey::install(Arc::new(PinHwMock {
            probe_blocking_thread: false,
        }));
        state.unlock(MASTER).await.unwrap();
        let info = serde_json::from_str::<serde_json::Value>(&state.info().await.unwrap()).unwrap();
        let device_id = uuid::Uuid::parse_str(info["device_id"].as_str().unwrap()).unwrap();
        assert!(
            baluard_core::vault::handle::cached_device_signing_key(dir.path(), device_id).is_some()
        );

        // Password-only proofs must work with the key unplugged and must not
        // let a temporary handle evict the live session's signing key.
        baluard_core::hwkey::uninstall();
        state.auth().reprompt_verify(MASTER).await.unwrap();
        assert!(
            baluard_core::vault::handle::cached_device_signing_key(dir.path(), device_id).is_some()
        );
        state
            .auth()
            .reprompt_verify("definitely-wrong")
            .await
            .unwrap_err();
        assert!(
            baluard_core::vault::handle::cached_device_signing_key(dir.path(), device_id).is_some()
        );

        let _ = state.auth().biometric_enable(MASTER).await;
        assert!(
            baluard_core::vault::handle::cached_device_signing_key(dir.path(), device_id).is_some(),
            "biometric password verification evicted the live signing key"
        );
    }
}

/// M1: device-file read-modify-write cycles (enable / disable / consent
/// / password change) mutate meta/device-privkey.json and the keywrap
/// as a pair; two racing ops can interleave the halves and strand the
/// seal against the keywrap, so they serialize per vault.
#[cfg(test)]
mod devkey_op_lock_tests {
    use super::VaultState;
    use super::pin_hw_escrow_tests::{HwEnvGuard, StoreGuard};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static OPEN_BINDINGS: AtomicUsize = AtomicUsize::new(0);
    static MAX_OPEN_BINDINGS: AtomicUsize = AtomicUsize::new(0);

    struct RacingMock;

    impl baluard_core::hwkey::HardwareKeyStore for RacingMock {
        fn backend_id(&self) -> &'static str {
            "racing"
        }

        fn probe(&self) -> baluard_core::hwkey::HwCapability {
            baluard_core::hwkey::HwCapability::Available {
                backend: "racing".into(),
            }
        }

        fn interaction(&self) -> baluard_core::hwkey::Interaction {
            baluard_core::hwkey::Interaction::PerUse
        }

        fn create_binding(
            &self,
            vault_id: uuid::Uuid,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::BindingInfo, baluard_core::error::BaluardError> {
            let open = OPEN_BINDINGS.fetch_add(1, Ordering::SeqCst) + 1;
            MAX_OPEN_BINDINGS.fetch_max(open, Ordering::SeqCst);
            // Widen the window: a second enable reaching create_binding
            // while the first is still here proves no serialization.
            std::thread::sleep(std::time::Duration::from_millis(150));
            OPEN_BINDINGS.fetch_sub(1, Ordering::SeqCst);
            Ok(baluard_core::hwkey::BindingInfo {
                binding: baluard_core::hwkey::binding_tag(vault_id),
                attestation: None,
            })
        }

        fn derive_ephemeral(
            &self,
            binding: &str,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<
            (
                baluard_core::hwkey::Handshake,
                baluard_core::hwkey::SharedSecret,
            ),
            baluard_core::error::BaluardError,
        > {
            let mut secret = [0u8; 32];
            for (index, byte) in binding.bytes().chain([0x04, 0x02]).enumerate() {
                secret[index % 32] ^= byte;
            }
            Ok((
                baluard_core::hwkey::Handshake(vec![0x04, 0x02]),
                zeroize::Zeroizing::new(secret),
            ))
        }

        fn derive(
            &self,
            binding: &str,
            handshake: &baluard_core::hwkey::Handshake,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::SharedSecret, baluard_core::error::BaluardError> {
            let mut secret = [0u8; 32];
            for (index, byte) in binding
                .bytes()
                .chain(handshake.0.iter().copied())
                .enumerate()
            {
                secret[index % 32] ^= byte;
            }
            Ok(zeroize::Zeroizing::new(secret))
        }

        fn delete_binding(&self, _: &str) -> Result<(), baluard_core::error::BaluardError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn device_key_operations_serialize_per_vault() {
        let _store = StoreGuard::hold();
        let _env = HwEnvGuard::clear();
        baluard_core::hwkey::install(Arc::new(RacingMock));
        MAX_OPEN_BINDINGS.store(0, Ordering::SeqCst);

        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(
                &serde_json::json!({"password": "op-lock-pass-1", "profile": "mobile_low"})
                    .to_string(),
            )
            .await
            .unwrap();
        state.unlock("op-lock-pass-1").await.unwrap();

        let auth = state.auth();
        let (a, b) = tokio::join!(
            auth.hw_enable(false, Some("racing".into())),
            auth.hw_enable(false, Some("racing".into())),
        );
        a.unwrap();
        b.unwrap();

        assert_eq!(
            MAX_OPEN_BINDINGS.load(Ordering::SeqCst),
            1,
            "racing enables overlapped inside create_binding"
        );
    }

    struct SlowSealMock;

    impl baluard_core::hwkey::HardwareKeyStore for SlowSealMock {
        fn backend_id(&self) -> &'static str {
            "slow-seal"
        }

        fn probe(&self) -> baluard_core::hwkey::HwCapability {
            baluard_core::hwkey::HwCapability::Available {
                backend: "slow-seal".into(),
            }
        }

        fn interaction(&self) -> baluard_core::hwkey::Interaction {
            baluard_core::hwkey::Interaction::PerUse
        }

        fn create_binding(
            &self,
            vault_id: uuid::Uuid,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::BindingInfo, baluard_core::error::BaluardError> {
            Ok(baluard_core::hwkey::BindingInfo {
                binding: baluard_core::hwkey::binding_tag(vault_id),
                attestation: None,
            })
        }

        fn derive_ephemeral(
            &self,
            binding: &str,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<
            (
                baluard_core::hwkey::Handshake,
                baluard_core::hwkey::SharedSecret,
            ),
            baluard_core::error::BaluardError,
        > {
            let mut secret = [0u8; 32];
            for (index, byte) in binding.bytes().chain([0x04, 0x02]).enumerate() {
                secret[index % 32] ^= byte;
            }
            Ok((
                baluard_core::hwkey::Handshake(vec![0x04, 0x02]),
                zeroize::Zeroizing::new(secret),
            ))
        }

        fn derive(
            &self,
            binding: &str,
            handshake: &baluard_core::hwkey::Handshake,
            _: baluard_core::hwkey::HwConsent,
        ) -> Result<baluard_core::hwkey::SharedSecret, baluard_core::error::BaluardError> {
            // The reopen tap: slow enough that the test can observe the
            // lock state while the "user holds the key" window is open.
            std::thread::sleep(std::time::Duration::from_millis(400));
            let mut secret = [0u8; 32];
            for (index, byte) in binding
                .bytes()
                .chain(handshake.0.iter().copied())
                .enumerate()
            {
                secret[index % 32] ^= byte;
            }
            Ok(zeroize::Zeroizing::new(secret))
        }

        fn delete_binding(&self, _: &str) -> Result<(), baluard_core::error::BaluardError> {
            Ok(())
        }
    }

    /// The chip wait in a password change must not pin the vault lock:
    /// other vault operations stay readable while the user holds the key.
    /// Multi-thread flavor: the unsplit path uses block_in_place, which
    /// panics on the current-thread test runtime.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn password_change_does_not_hold_the_write_lock_across_taps() {
        let _store = StoreGuard::hold();
        let _env = HwEnvGuard::clear();
        baluard_core::hwkey::install(Arc::new(SlowSealMock));

        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(VaultState::new(dir.path().to_path_buf()));
        let old_pass = format!("slow-seal-pass-{}", 1);
        let new_pass = format!("slow-seal-pass-{}", 2);
        state
            .create_vault(
                &serde_json::json!({"password": old_pass, "profile": "mobile_low"}).to_string(),
            )
            .await
            .unwrap();
        state.unlock(&old_pass).await.unwrap();
        state
            .auth()
            .hw_enable(false, Some("slow-seal".into()))
            .await
            .unwrap();

        let changer = {
            let st = state.clone();
            let old = old_pass.clone();
            let new = new_pass.clone();
            tokio::spawn(async move { st.auth().change_master_password(&old, &new).await })
        };
        // Give the change time to reach its chip wait (which runs under
        // the write lock on the unsplit path).
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        state.is_unlocked().await;
        let elapsed = started.elapsed();
        changer.await.unwrap().unwrap();
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "a vault read blocked {elapsed:?} behind the password change's tap"
        );

        state.lock().await.unwrap();
        state.unlock(&new_pass).await.unwrap();
    }
}

#[cfg(test)]
mod app_match_context_tests {
    use super::app_match_context;

    /// Absent settings must behave like present-but-unset: the suggest
    /// default is on and the per-(package, domain) trust prompt is the
    /// consent gate. The old `settings?` arm failed a settings-less vault
    /// closed to no suggestions, contradicting the absent-field-means-on
    /// default.
    #[test]
    fn missing_settings_follow_the_on_default() {
        let ctx = app_match_context(None, "androidapp://com.github.android");
        assert!(ctx.is_some(), "missing settings must not kill suggestions");
    }

    #[test]
    fn explicit_opt_out_still_wins() {
        let s = baluard_core::vault::manifest::VaultSettings {
            suggest_app_logins: Some(false),
            ..Default::default()
        };
        assert!(app_match_context(Some(&s), "androidapp://com.github.android").is_none());
    }
}

#[cfg(test)]
mod autofill_add_uri_tests {
    use super::VaultState;

    const PASSWORD: &str = "autofill-add-uri-suite-pw";

    async fn unlocked_state(dir: &tempfile::TempDir) -> VaultState {
        let state = VaultState::new(dir.path().to_path_buf());
        let payload =
            serde_json::json!({ "password": PASSWORD, "profile": "mobile_low" }).to_string();
        state.create_vault(&payload).await.unwrap();
        state
    }

    async fn login_id(state: &VaultState, extra: &str) -> String {
        let raw =
            format!(r#"{{"name":"Site","kind":{{"type":"login","data":{{"uris":[{extra}]}}}}}}"#);
        // add_cipher returns the bare generated id.
        state.ciphers().add_cipher(&raw).await.unwrap()
    }

    /// The happy path: a fill origin the entry never saw lands at the end
    /// of the URI list, so future autofill queries match the same app.
    #[tokio::test]
    async fn app_uri_is_appended() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;
        let id = login_id(&state, r#"{"uri":"https://site.example"}"#).await;
        assert!(
            state
                .ciphers()
                .autofill_add_uri(&id, "androidapp://com.site.app")
                .await
                .unwrap()
        );
        let c = serde_json::from_str::<serde_json::Value>(
            &state.ciphers().get_cipher(&id, true).await.unwrap(),
        )
        .unwrap();
        let uris = c["kind"]["data"]["uris"].as_array().unwrap();
        assert_eq!(uris.len(), 2);
        assert_eq!(uris[1]["uri"], "androidapp://com.site.app");
    }

    /// A second tap of Autofill & save must not grow the list: the same
    /// origin is a no-op, and the kept strategy of earlier URIs is intact.
    #[tokio::test]
    async fn duplicate_uri_is_a_no_op() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;
        let id = login_id(&state, r#"{"uri":"https://site.example"}"#).await;
        assert!(
            state
                .ciphers()
                .autofill_add_uri(&id, "androidapp://com.site.app")
                .await
                .unwrap()
        );
        assert!(
            !state
                .ciphers()
                .autofill_add_uri(&id, "androidapp://com.site.app")
                .await
                .unwrap()
        );
        let c = serde_json::from_str::<serde_json::Value>(
            &state.ciphers().get_cipher(&id, true).await.unwrap(),
        )
        .unwrap();
        assert_eq!(c["kind"]["data"]["uris"].as_array().unwrap().len(), 2);
    }

    /// G18: a reprompt-protected entry demands the master password, so a
    /// background autofill flow must never write to it even when unlocked.
    #[tokio::test]
    async fn reprompt_entry_is_refused() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;
        let raw = r#"{"name":"Bank","reprompt":true,"kind":{"type":"login","data":{}}}"#;
        let id = state.ciphers().add_cipher(raw).await.unwrap();
        assert!(
            state
                .ciphers()
                .autofill_add_uri(&id, "androidapp://com.bank.app")
                .await
                .is_err()
        );
    }

    /// Non-login kinds have no URI list to grow: refuse instead of
    /// silently converting the entry.
    #[tokio::test]
    async fn secure_note_is_refused() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;
        let raw = r#"{"name":"Note","kind":{"type":"secureNote"}}"#;
        let id = state.ciphers().add_cipher(raw).await.unwrap();
        assert!(
            state
                .ciphers()
                .autofill_add_uri(&id, "androidapp://com.note.app")
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod ssh_serve_sticky_tests {
    use super::VaultState;

    const PASSWORD: &str = "sticky-agent-suite-pw";

    async fn unlocked_state(dir: &tempfile::TempDir) -> VaultState {
        let state = VaultState::new(dir.path().to_path_buf());
        let payload =
            serde_json::json!({ "password": PASSWORD, "profile": "mobile_low" }).to_string();
        state.create_vault(&payload).await.unwrap();
        state
    }

    /// A mobile- or old-desktop-style ssh edit re-serializes kind.data
    /// without serve_via_agent; the merge must carry the stored flag
    /// forward instead of serde-defaulting it off. An explicit false
    /// still turns serving off.
    #[tokio::test]
    async fn ssh_edit_without_the_serve_key_preserves_the_flag() {
        let _env = crate::test_support::lock_env();
        let dir = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", dir.path());
        }
        let state = unlocked_state(&dir).await;

        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"git","kind":{"type":"sshKey","data":{
                    "public_key":"ssh-ed25519 AAAA",
                    "serve_via_agent":true
                }}}"#,
            )
            .await
            .unwrap();

        // Mobile-style edit: kind.data carries no serve_via_agent key.
        state
            .ciphers()
            .update_cipher(&format!(
                r#"{{"id":"{id}","name":"git renamed","kind":{{"type":"sshKey","data":{{
                    "public_key":"ssh-ed25519 AAAA",
                    "key_fingerprint":"SHA256:abc"
                }}}}}}"#,
            ))
            .await
            .unwrap();

        let back = state.ciphers().get_cipher(&id, true).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert_eq!(
            v["kind"]["data"]["serve_via_agent"],
            serde_json::json!(true),
            "sticky flag must survive an edit that omits it"
        );

        // An explicit false turns it off.
        state
            .ciphers()
            .update_cipher(&format!(
                r#"{{"id":"{id}","kind":{{"type":"sshKey","data":{{
                    "public_key":"ssh-ed25519 AAAA",
                    "serve_via_agent":false
                }}}}}}"#
            ))
            .await
            .unwrap();
        let back = state.ciphers().get_cipher(&id, true).await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&back).unwrap();
        assert_eq!(
            v["kind"]["data"]["serve_via_agent"],
            serde_json::json!(false)
        );
    }
}

#[cfg(test)]
mod list_snapshot_tests {
    use super::VaultState;
    use serde_json::Value;

    async fn state_with_ciphers(n: usize) -> (tempfile::TempDir, VaultState, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"snapshot-test-passphrase-42","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            ids.push(
                state
                    .ciphers().add_cipher(&format!(
                        r#"{{"name":"Item {i}","kind":{{"type":"login","data":{{"username":"u{i}"}}}}}}"#
                    ))
                    .await
                    .unwrap(),
            );
        }
        (dir, state, ids)
    }

    #[tokio::test]
    async fn list_ids_envelope_is_sorted_and_complete() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let (_dir, state, added) = state_with_ciphers(5).await;
        let env: Value =
            serde_json::from_str(&state.ciphers().list_ids_envelope().await.unwrap()).unwrap();
        let ids = env["ids"].as_array().unwrap();
        assert_eq!(ids.len(), added.len());
        assert_eq!(env["total"].as_u64().unwrap(), added.len() as u64);
        assert_eq!(env["unreadable"].as_u64().unwrap(), 0);
        let got: Vec<&str> = ids.iter().map(|s| s.as_str().unwrap()).collect();
        let mut sorted = got.clone();
        sorted.sort_unstable();
        assert_eq!(got, sorted);
        for id in &added {
            assert!(got.contains(&id.as_str()), "missing {id}");
        }
    }

    #[tokio::test]
    async fn list_full_batch_returns_exactly_requested_envelopes() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let (_dir, state, added) = state_with_ciphers(4).await;
        let payload = serde_json::json!({ "ids": [added[0], added[2]] }).to_string();
        let env: Value =
            serde_json::from_str(&state.ciphers().list_full_batch(&payload).await.unwrap())
                .unwrap();
        let ciphers = env["ciphers"].as_array().unwrap();
        assert_eq!(ciphers.len(), 2);
        let mut got: Vec<&str> = ciphers
            .iter()
            .map(|c| c["_meta"]["id"].as_str().unwrap())
            .collect();
        got.sort_unstable();
        let mut want = vec![added[0].as_str(), added[2].as_str()];
        want.sort_unstable();
        assert_eq!(got, want);
        assert!(ciphers[0]["name"].is_string());
        let collection_id = &ciphers[0]["_meta"]["collection_id"];
        assert!(collection_id.is_null() || collection_id.is_string());
        assert_eq!(env["missing"], 0);

        // Ids absent from the vault are counted, not served and not fatal:
        // the walk reconciles exactly or the client throws and retries.
        let with_bogus =
            serde_json::json!({ "ids": [added[0], added[1], uuid::Uuid::new_v4().to_string()] })
                .to_string();
        let env: Value =
            serde_json::from_str(&state.ciphers().list_full_batch(&with_bogus).await.unwrap())
                .unwrap();
        assert_eq!(env["ciphers"].as_array().unwrap().len(), 2);
        assert_eq!(env["missing"], 1);
    }

    #[tokio::test]
    async fn batch_walk_excludes_ciphers_added_after_the_ids_snapshot() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let (_dir, state, _added) = state_with_ciphers(2).await;
        let snap: Value =
            serde_json::from_str(&state.ciphers().list_ids_envelope().await.unwrap()).unwrap();
        let snap_ids: Vec<String> = snap["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect();
        // A sync pull landing between the id snapshot and the envelope
        // batches must not enter the walk: the id set is client-owned.
        state
            .ciphers()
            .add_cipher(r#"{"name":"Late","kind":{"type":"login","data":{"username":"late"}}}"#)
            .await
            .unwrap();
        let payload = serde_json::json!({ "ids": snap_ids }).to_string();
        let env: Value =
            serde_json::from_str(&state.ciphers().list_full_batch(&payload).await.unwrap())
                .unwrap();
        assert_eq!(env["ciphers"].as_array().unwrap().len(), snap_ids.len());
    }

    #[tokio::test]
    async fn remote_enroll_end_to_end_and_security_guards() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir_a = tempfile::tempdir().unwrap();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare_url = bare_dir.path().to_str().unwrap().to_string();
        let bare_repo = git2::Repository::init_bare(bare_dir.path()).unwrap();
        let _ = bare_repo.set_head("refs/heads/main");

        let state_a = VaultState::new(dir_a.path().to_path_buf());
        state_a
            .create_vault(r#"{"password":"Master-Pass-99","profile":"desktop_std"}"#)
            .await
            .unwrap();
        {
            let guard = state_a.inner.read().await;
            let h = guard.as_ref().unwrap();
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &h.path,
                &h.device_id.to_string(),
                h.devkey_seal().as_deref(),
            );
            let repo = engine.init_repo().unwrap();
            repo.remote("origin", &bare_url).unwrap();
            engine.commit_all(&repo, "init").unwrap();
            engine.push(&repo, "origin").unwrap();
        }

        // Device B clones the bare repo (no local device-privkey.json).
        let dir_b = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let state_b = std::sync::Arc::new(VaultState::new(dir_b.path().to_path_buf()));

        let begin_res: Value = serde_json::from_str(
            &state_b
                .devices()
                .begin_remote_enroll(r#"{"password":"Master-Pass-99","device_name":"Mobile B"}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        let code = begin_res["code"].as_str().unwrap().to_string();

        // Device A lists pending enroll requests (without leaking device_name).
        let list_res: Value =
            serde_json::from_str(&state_a.devices().enroll_requests("{}").await.unwrap()).unwrap();
        assert_eq!(list_res["can_approve"], true);
        assert_eq!(list_res["requests"].as_array().unwrap().len(), 1);
        assert!(list_res["requests"][0].get("device_name").is_none());

        // Device A approves with code + master password.
        let approve_payload = serde_json::json!({
            "code": code,
            "password": "Master-Pass-99",
        })
        .to_string();
        let approve_res: Value = serde_json::from_str(
            &state_a
                .devices()
                .approve_enroll(&approve_payload)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(approve_res["approved"], true);
        let b_device_id = approve_res["device_id"].as_str().unwrap().to_string();

        // Device B polls, verifies KEK-MAC + rk-canary, seals privkey, and unlocks!
        let poll_res: Value =
            serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_res["status"], "approved");
        assert_eq!(poll_res["unlocked"], true);
        assert_eq!(poll_res["device_id"], b_device_id);
        assert!(dir_b.path().join("meta/device-privkey.json").exists());
        assert!(state_b.inner.read().await.is_some());

        // Already-enrolled device refuses begin_remote_enroll.
        let re_err = state_b
            .devices()
            .begin_remote_enroll(r#"{"password":"Master-Pass-99","device_name":"Mobile B"}"#)
            .await
            .unwrap_err();
        assert!(re_err.contains("already enrolled"), "got {re_err}");
    }

    /// The mobile requester flow must not need a full vault open before
    /// enrollment: on a clone of a vault with two or more enrolled devices
    /// `find_device_id` has no local identity to match, so `open` fails
    /// while begin/poll still work on the path (BL0006).
    #[tokio::test]
    async fn remote_enroll_survives_multi_device_clone_without_open() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let pw = "bl6-test-passphrase";
        let dir_a = tempfile::tempdir().unwrap();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare_url = bare_dir.path().to_str().unwrap().to_string();
        let bare_repo = git2::Repository::init_bare(bare_dir.path()).unwrap();
        let _ = bare_repo.set_head("refs/heads/main");

        let state_a = VaultState::new(dir_a.path().to_path_buf());
        state_a
            .create_vault(
                &serde_json::json!({ "password": pw, "profile": "desktop_std" }).to_string(),
            )
            .await
            .unwrap();
        {
            let guard = state_a.inner.read().await;
            let h = guard.as_ref().unwrap();
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &h.path,
                &h.device_id.to_string(),
                h.devkey_seal().as_deref(),
            );
            let repo = engine.init_repo().unwrap();
            repo.remote("origin", &bare_url).unwrap();
            engine.commit_all(&repo, "init").unwrap();
            engine.push(&repo, "origin").unwrap();
        }

        // Enroll device C so the clone below carries a second keywrap.
        let dir_c = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_c.path()).unwrap();
        let state_c = std::sync::Arc::new(VaultState::new(dir_c.path().to_path_buf()));
        let begin_c: Value = serde_json::from_str(
            &state_c
                .devices()
                .begin_remote_enroll(
                    &serde_json::json!({ "password": pw, "device_name": "Device C" }).to_string(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        let approve_c =
            serde_json::json!({ "code": begin_c["code"].as_str().unwrap(), "password": pw })
                .to_string();
        serde_json::from_str::<Value>(&state_a.devices().approve_enroll(&approve_c).await.unwrap())
            .unwrap();
        let poll_c: Value =
            serde_json::from_str(&state_c.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_c["status"], "approved");
        // approve_enroll already pushed main, so origin now has two keywraps.

        // Device B clones the two-device vault: two keywrap files, no local
        // identity (meta/device-id is gitignored, privkeys never sync).
        let dir_b = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let state_b = std::sync::Arc::new(VaultState::new(dir_b.path().to_path_buf()));

        // Full open must fail pre-enrollment: this is the exact failure the
        // mobile openVault call hit in the field.
        let open_err = state_b.open().await.unwrap_err();
        assert!(
            open_err.contains("matching device keywrap not found"),
            "got {open_err}"
        );

        // The enrollment flow runs on the unopened state instead.
        let begin_b: Value = serde_json::from_str(
            &state_b
                .devices()
                .begin_remote_enroll(
                    &serde_json::json!({ "password": pw, "device_name": "Mobile B" }).to_string(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        let code_b = begin_b["code"].as_str().unwrap().to_string();

        let list_b: Value =
            serde_json::from_str(&state_a.devices().enroll_requests("{}").await.unwrap()).unwrap();
        assert_eq!(list_b["requests"].as_array().unwrap().len(), 1);

        let approve_b = serde_json::json!({ "code": code_b, "password": pw }).to_string();
        let approved_b: Value =
            serde_json::from_str(&state_a.devices().approve_enroll(&approve_b).await.unwrap())
                .unwrap();
        assert_eq!(approved_b["approved"], true);

        let poll_b: Value =
            serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_b["status"], "approved");
        assert_eq!(poll_b["unlocked"], true);
        assert!(state_b.inner.read().await.is_some());
    }

    #[tokio::test]
    async fn remote_enroll_refuses_wrong_code_and_rejects_replay() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir_a = tempfile::tempdir().unwrap();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare_url = bare_dir.path().to_str().unwrap().to_string();
        let bare_repo = git2::Repository::init_bare(bare_dir.path()).unwrap();
        let _ = bare_repo.set_head("refs/heads/main");

        let state_a = VaultState::new(dir_a.path().to_path_buf());
        state_a
            .create_vault(r#"{"password":"Master-Pass-99","profile":"desktop_std"}"#)
            .await
            .unwrap();
        {
            let guard = state_a.inner.read().await;
            let h = guard.as_ref().unwrap();
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &h.path,
                &h.device_id.to_string(),
                h.devkey_seal().as_deref(),
            );
            let repo = engine.init_repo().unwrap();
            repo.remote("origin", &bare_url).unwrap();
            engine.commit_all(&repo, "init").unwrap();
            engine.push(&repo, "origin").unwrap();
        }

        let dir_b = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let state_b = std::sync::Arc::new(VaultState::new(dir_b.path().to_path_buf()));
        let begin_res: Value = serde_json::from_str(
            &state_b
                .devices()
                .begin_remote_enroll(r#"{"password":"Master-Pass-99","device_name":"Mobile B"}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        let code = begin_res["code"].as_str().unwrap().to_string();
        let req_id = begin_res["req_id"].as_str().unwrap().to_string();
        let epoch = {
            let guard = state_a.inner.read().await;
            guard.as_ref().unwrap().unlocked().sgk().unwrap().epoch()
        };

        // Wrong code must fail.
        let wrong = state_a
            .devices()
            .approve_enroll(
                &serde_json::json!({ "code": "00000000", "password": "Master-Pass-99" })
                    .to_string(),
            )
            .await
            .unwrap_err();
        assert!(wrong.contains("No pending enrollment request matched"));

        // Deny clears the request and Device B sees status: denied.
        state_a
            .devices()
            .deny_enroll(&serde_json::json!({ "req_id": req_id, "epoch": epoch }).to_string())
            .await
            .unwrap();
        let list_after: Value =
            serde_json::from_str(&state_a.devices().enroll_requests("{}").await.unwrap()).unwrap();
        assert!(list_after["requests"].as_array().unwrap().is_empty());

        // Replaying the denied request's code must fail.
        let replay_err = state_a
            .devices()
            .approve_enroll(
                &serde_json::json!({ "code": code, "password": "Master-Pass-99" }).to_string(),
            )
            .await
            .unwrap_err();
        assert!(replay_err.contains("No pending enrollment request matched"));

        let poll_denied: Value =
            serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_denied["status"], "denied");
    }

    #[tokio::test]
    async fn remote_enroll_rejects_forged_keywrap_substitution() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir_a = tempfile::tempdir().unwrap();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare_url = bare_dir.path().to_str().unwrap().to_string();
        let bare_repo = git2::Repository::init_bare(bare_dir.path()).unwrap();
        let _ = bare_repo.set_head("refs/heads/main");

        let state_a = VaultState::new(dir_a.path().to_path_buf());
        state_a
            .create_vault(r#"{"password":"Master-Pass-99","profile":"desktop_std"}"#)
            .await
            .unwrap();
        let (a_dev, a_seal) = {
            let guard = state_a.inner.read().await;
            let h = guard.as_ref().unwrap();
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &h.path,
                &h.device_id.to_string(),
                h.devkey_seal().as_deref(),
            );
            let repo = engine.init_repo().unwrap();
            repo.remote("origin", &bare_url).unwrap();
            engine.commit_all(&repo, "init").unwrap();
            engine.push(&repo, "origin").unwrap();
            (h.device_id.to_string(), h.devkey_seal())
        };

        let dir_b = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let state_b = std::sync::Arc::new(VaultState::new(dir_b.path().to_path_buf()));
        let begin_res: Value = serde_json::from_str(
            &state_b
                .devices()
                .begin_remote_enroll(r#"{"password":"Master-Pass-99","device_name":"Mobile B"}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        let code = begin_res["code"].as_str().unwrap().to_string();

        let approve_res: Value = serde_json::from_str(
            &state_a
                .devices()
                .approve_enroll(
                    &serde_json::json!({ "code": code, "password": "Master-Pass-99" }).to_string(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        let b_dev = approve_res["device_id"].as_str().unwrap();

        // Attacker tampers with Device B's keywrap on main after approval.
        std::fs::write(
            dir_a.path().join(format!("meta/keywrap/{b_dev}.json")),
            b"{}",
        )
        .unwrap();
        let engine_a =
            baluard_core::sync::engine::SyncEngine::new(dir_a.path(), &a_dev, a_seal.as_deref());
        let repo_a = engine_a.open_repo().unwrap();
        engine_a.commit_all(&repo_a, "tamper keywrap").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        // Tampered keywrap must be ignored (never written/unlocked), keeping pending status (anti-DoS).
        let poll_res: Value =
            serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_res["status"], "pending");
        assert!(!dir_b.path().join("meta/device-privkey.json").exists());
        assert!(state_b.inner.read().await.is_none());
    }

    #[tokio::test]
    async fn remote_enroll_flood_collision_team_and_rollback_guards() {
        if !baluard_core::keyring_disabled() {
            return;
        }
        let dir_a = tempfile::tempdir().unwrap();
        let bare_dir = tempfile::tempdir().unwrap();
        let bare_url = bare_dir.path().to_str().unwrap().to_string();
        let bare_repo = git2::Repository::init_bare(bare_dir.path()).unwrap();
        let _ = bare_repo.set_head("refs/heads/main");

        let state_a = VaultState::new(dir_a.path().to_path_buf());
        state_a
            .create_vault(r#"{"password":"Master-Pass-99","profile":"desktop_std"}"#)
            .await
            .unwrap();
        let (a_dev, a_seal, vault_id, epoch, reg_ver) = {
            let guard = state_a.inner.read().await;
            let h = guard.as_ref().unwrap();
            let engine = baluard_core::sync::engine::SyncEngine::new(
                &h.path,
                &h.device_id.to_string(),
                h.devkey_seal().as_deref(),
            );
            let repo = engine.init_repo().unwrap();
            repo.remote("origin", &bare_url).unwrap();
            engine.commit_all(&repo, "init").unwrap();
            engine.push(&repo, "origin").unwrap();
            (
                h.device_id.to_string(),
                h.devkey_seal(),
                h.vault_id.to_string(),
                h.unlocked().sgk().unwrap().epoch(),
                h.device_manager.registry().version as u64,
            )
        };

        // Flood with 8 junk requests before the real request.
        let kek =
            baluard_core::vault::canary::derive_verified_kek_at(dir_a.path(), "Master-Pass-99")
                .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let dir_junk = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_junk.path()).unwrap();
        for i in 0..8u8 {
            let (_xs, xp) = baluard_core::crypto::hpke_wrap::generate_x25519_keypair();
            let (es, ev) = baluard_core::crypto::signature::generate_ed25519_keypair();
            let did = uuid::Uuid::new_v4();
            let payload = baluard_core::device_manager::EnrollmentPayload {
                device_id: did,
                encryption_public_key: hex::encode(xp.to_bytes()),
                signing_public_key: hex::encode(
                    baluard_core::crypto::signature::verifying_key_bytes(&ev),
                ),
                timestamp: now,
                nonce: hex::encode([i + 1; 32]),
                name: format!("Junk {i}"),
                vault_id: Some(vault_id.clone()),
                epoch: Some(epoch),
                registry_version: Some(reg_ver),
                hybrid_encryption_public_key: None,
                pq_signing_public_key: None,
                sig_algo: 0,
            };
            let tag = baluard_core::crypto::device_enroll::compute_enroll_request_tag(
                &kek,
                "JKMN-2345",
                &payload,
                now,
            )
            .unwrap();
            let eng = baluard_core::sync::engine::SyncEngine::new(
                dir_junk.path(),
                &did.to_string(),
                None,
            )
            .with_signing_key_bytes(&es.to_bytes());
            let r = eng.open_repo().unwrap();
            eng.publish_enroll_request(&r, "origin", &payload, &tag, now)
                .unwrap();
        }

        // Now Device B sends the real request AFTER the 8 junk requests.
        let dir_b = tempfile::tempdir().unwrap();
        git2::Repository::clone(&bare_url, dir_b.path()).unwrap();
        let state_b = std::sync::Arc::new(VaultState::new(dir_b.path().to_path_buf()));
        let begin_res: Value = serde_json::from_str(
            &state_b
                .devices()
                .begin_remote_enroll(r#"{"password":"Master-Pass-99","device_name":"Real B"}"#)
                .await
                .unwrap(),
        )
        .unwrap();
        let code = begin_res["code"].as_str().unwrap().to_string();

        // Break Device B's origin temporarily -> transient poll error keeps pending_enroll.
        {
            let repo_b = git2::Repository::open(dir_b.path()).unwrap();
            repo_b
                .remote_set_url("origin", "/nonexistent/bare.git")
                .unwrap();
            let transient: Value =
                serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                    .unwrap();
            assert_eq!(transient["status"], "pending");
            repo_b.remote_set_url("origin", &bare_url).unwrap();
        }

        // Break Device A's origin to test rollback on push failure.
        let pre_devices = std::fs::read(dir_a.path().join("meta/devices.json")).unwrap();
        let pre_dev_state = std::fs::read(dir_a.path().join("meta/device-state.json")).ok();
        {
            let repo_a = git2::Repository::open(dir_a.path()).unwrap();
            repo_a
                .remote_set_url("origin", "/nonexistent/bare.git")
                .unwrap();
            let push_err = state_a
                .devices()
                .approve_enroll(
                    &serde_json::json!({ "code": code, "password": "Master-Pass-99" }).to_string(),
                )
                .await
                .unwrap_err();
            assert!(!push_err.is_empty());
            assert_eq!(
                std::fs::read(dir_a.path().join("meta/devices.json")).unwrap(),
                pre_devices
            );
            assert_eq!(
                std::fs::read(dir_a.path().join("meta/device-state.json")).ok(),
                pre_dev_state
            );
            assert!(
                std::fs::read_dir(dir_a.path().join("meta/enrollments"))
                    .map(|mut d| d.next().is_none())
                    .unwrap_or(true)
            );
            repo_a.remote_set_url("origin", &bare_url).unwrap();
        }

        // Approve succeeds even behind 8 junk requests.
        let approve_res: Value = serde_json::from_str(
            &state_a
                .devices()
                .approve_enroll(
                    &serde_json::json!({ "code": code, "password": "Master-Pass-99" }).to_string(),
                )
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(approve_res["approved"], true);

        // Device B recovers from transient poll error and completes enrollment + unlock.
        let poll_res: Value =
            serde_json::from_str(&state_b.devices().poll_remote_enroll("{}").await.unwrap())
                .unwrap();
        assert_eq!(poll_res["status"], "approved");
        assert_eq!(poll_res["unlocked"], true);

        // Collision refusal: two pending requests with the same code must fail.
        for j in 0..2u8 {
            let (_xs, xp) = baluard_core::crypto::hpke_wrap::generate_x25519_keypair();
            let (es, ev) = baluard_core::crypto::signature::generate_ed25519_keypair();
            let did = uuid::Uuid::new_v4();
            let payload = baluard_core::device_manager::EnrollmentPayload {
                device_id: did,
                encryption_public_key: hex::encode(xp.to_bytes()),
                signing_public_key: hex::encode(
                    baluard_core::crypto::signature::verifying_key_bytes(&ev),
                ),
                timestamp: now,
                nonce: hex::encode([j + 50; 32]),
                name: format!("Dup {j}"),
                vault_id: Some(vault_id.clone()),
                epoch: Some(epoch),
                registry_version: Some(reg_ver),
                hybrid_encryption_public_key: None,
                pq_signing_public_key: None,
                sig_algo: 0,
            };
            let tag = baluard_core::crypto::device_enroll::compute_enroll_request_tag(
                &kek,
                "VWXY-6789",
                &payload,
                now,
            )
            .unwrap();
            let eng = baluard_core::sync::engine::SyncEngine::new(
                dir_junk.path(),
                &did.to_string(),
                None,
            )
            .with_signing_key_bytes(&es.to_bytes());
            let r = eng.open_repo().unwrap();
            eng.publish_enroll_request(&r, "origin", &payload, &tag, now)
                .unwrap();
        }
        let dup_err = state_a
            .devices()
            .approve_enroll(
                &serde_json::json!({ "code": "VWXY-6789", "password": "Master-Pass-99" })
                    .to_string(),
            )
            .await
            .unwrap_err();
        assert!(
            dup_err.contains("Multiple pending requests matched"),
            "got {dup_err}"
        );

        // Team-shape fail-closed check on all paths.
        baluard_core::vault::space_meta::write_shape_marker(dir_a.path(), epoch).unwrap();
        let list_team: Value =
            serde_json::from_str(&state_a.devices().enroll_requests("{}").await.unwrap()).unwrap();
        assert_eq!(list_team["can_approve"], false);
        let app_team = state_a
            .devices()
            .approve_enroll(
                &serde_json::json!({ "code": "VWXY-6789", "password": "Master-Pass-99" })
                    .to_string(),
            )
            .await
            .unwrap_err();
        assert!(app_team.contains("team vaults"), "got {app_team}");
        let deny_team = state_a
            .devices()
            .deny_enroll(r#"{"req_id":"x"}"#)
            .await
            .unwrap_err();
        assert!(deny_team.contains("team vaults"), "got {deny_team}");

        // Standalone access must also fail closed on team vaults (M1).
        let sa_list_team: Value =
            serde_json::from_str(&state_a.devices().standalone_requests("{}").await.unwrap())
                .unwrap();
        assert_eq!(sa_list_team["can_approve"], false);
        let sa_app_team = state_a
            .devices().approve_standalone(
                &serde_json::json!({ "code": "VWXY-6789", "password": "correct horse battery staple" })
                    .to_string(),
            )
            .await
            .unwrap_err();
        assert!(sa_app_team.contains("team vaults"), "got {sa_app_team}");
        let sa_deny_team = state_a
            .devices()
            .deny_standalone(&serde_json::json!({ "req_id": "x", "epoch": epoch }).to_string())
            .await
            .unwrap_err();
        assert!(sa_deny_team.contains("team vaults"), "got {sa_deny_team}");

        // Cap helper preserves both oldest and newest entries under flood (M2).
        let capped =
            crate::domains::devices::DevicesHandle::cap_oldest_and_newest((0..20).collect(), 8);
        assert_eq!(capped, vec![0, 1, 2, 3, 16, 17, 18, 19]);
        let _ = (a_dev, a_seal);
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn unlock_tail_does_not_activate_autosync_after_lock_bumps_generation() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        let unlock_gen = state
            .autosync_lock_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        state.lock().await.unwrap();
        let activated = state
            .activate_autosync_if_generation(
                unlock_gen,
                "test-device".to_string(),
                Some(zeroize::Zeroizing::new([0x42u8; 32])),
                None,
            )
            .await;
        assert!(!activated, "stale generation must not activate autosync");
        assert!(
            !state.autosync.is_active().await,
            "autosync must remain inactive after lock"
        );

        // Also cover the mid-lock interleaving: generation read after lock()'s
        // first bump, then lock() completes (write-lock bump + final deactivate).
        let state2 = VaultState::new(dir.path().to_path_buf());
        let pre_write_lock_gen = state2
            .autosync_lock_generation
            .load(std::sync::atomic::Ordering::SeqCst);
        state2
            .session_generation
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        state2.lock().await.unwrap();
        let activated2 = state2
            .activate_autosync_if_generation(
                pre_write_lock_gen,
                "test-device".to_string(),
                Some(zeroize::Zeroizing::new([0x42u8; 32])),
                None,
            )
            .await;
        assert!(
            !activated2,
            "write-lock generation bump must prevent post-lock activation"
        );
        assert!(!state2.autosync.is_active().await);
    }
}
