//! Auto-sync coordinator (one per connected vault).
//!
//! Activates only when the vault has a remote + a connected provider. Drives a
//! debounced push after every CRUD mutation, a periodic background pull, and
//! offline retry. This is the daemon-side engine; the desktop (and future
//! mobile) are pure pollers of [`AutoSyncHandle::status`].
//!
//! Design notes (see auto-sync architecture decision, 2026-06-26):
//! - Push is debounced (5s coalesce) so a burst of edits = one commit + one
//!   round-trip, unlike Bitwarden's immediate-push-per-save which would spam a
//!   git remote with N commits.
//! - True conflicts (both devices changed the same field) are auto-resolved by
//!   newest mtime; the merged cipher is committed and pushed, and a conflict
//!   event is recorded for the desktop banner. We never discard local edits:
//!   they remain in local git history.
//! - The coordinator is gated behind `git-sync` everywhere sync work happens.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

/// Debounce window after a mutation before we commit + push.
const LOOP_SLICE_SECS: u64 = 10;
const PUSH_DEBOUNCE_SECS: u64 = 5;
/// Background pull cadence when idle + online. Serverless architecture (git
/// remote IS the server, no push channel), so this sweeps up other-device
/// edits. 30 min: aggressive enough for multi-device, quiet enough to avoid a
/// predictable periodic heartbeat (T14 timing-fingerprint). Focus-regain and
/// unlock do event-driven pulls for snappiness; this is the idle fallback.
const PULL_INTERVAL_SECS: u64 = 30 * 60;
/// Minimum gap between a focus-triggered pull and the last sync. Prevents a
/// pull on every window focus flicker when we synced moments ago.
const FOCUS_PULL_MIN_GAP_SECS: u64 = 10 * 60;
/// Connectivity probe cadence while offline.
const OFFLINE_POLL_SECS: u64 = 30;
/// Wall-clock budget for a background-flush push (`on_background`). Shorter
/// than [`SYNC_OP_TIMEOUT`] because mobile OS background-task budgets
/// (Android `goAsync` can be a few seconds under memory pressure; iOS
/// `beginBackgroundTask` ~30s) can be killed before a 60s git op completes.
/// A kill mid-flush leaves the edit local (commit-pull-push ordering is
/// corruption-safe); the next foreground/unlock pull catches it. Peer-reviewed
/// decision (isolated peer review 2026-07-23): do NOT lower the shared
/// `SYNC_OP_TIMEOUT` for this, give the flush its own budget.
const BG_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// Wall-clock budget for a single sync operation (pull/push/finalize). Bounds
/// `spawn_blocking` git work so a hung remote cannot leak a thread or stall the
/// cycle. Previously `handler::SYNC_OP_TIMEOUT`; moved here (Phase 0 runtime
/// extraction) so the runtime owns its own sync timeouts independently of the
/// daemon transport layer.
pub const SYNC_OP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Coordinator state, surfaced to clients via [`AutoSyncHandle::status`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AutoSyncState {
    /// Active remote, nothing pending.
    Idle,
    /// Local change waiting out the debounce window.
    Dirty,
    /// Pull/merge/push in flight.
    Syncing,
    /// Remote unreachable; retrying on a timer.
    Offline,
    /// Pull hit a conflict the daemon opted to pause for field-level
    /// resolution (Phase 2b). One or more `PendingConflictState` are held on
    /// `Inner`; the UI surfaces them via `sync.conflict` and the user's
    /// verdict resumes the cycle via `sync.conflict.resolve`. The background
    /// loop and debounce DO NOT fire in this state (the repo is mid-merge);
    /// they resume once the queue drains.
    NeedsDecision,
}

impl AutoSyncState {
    /// Stable lowercase tag for diagnostics output. Deliberately a method,
    /// not a serde change: AutoSyncStatus's wire shape is consumed by the
    /// desktop already and must not shift.
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Dirty => "dirty",
            Self::Syncing => "syncing",
            Self::Offline => "offline",
            Self::NeedsDecision => "needs_decision",
        }
    }
}

/// Consecutive access-denied sync cycles after which the removal-notice
/// surface reports "you may have been removed". Deliberately above one:
/// a single rejected fetch can be an expired token or an MFA prompt;
/// persistence across cycles is the kicked signal.
pub const ACCESS_DENIED_STREAK_FOR_REMOVAL: u32 = 3;

/// What a user-triggered pull actually did. Surfaced through the FFI so a
/// "Synced" toast can never mean "nothing happened": the silent no-op arms
/// (inactive coordinator, conflict-paused, busy cycle) become outcomes the
/// UI can name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PullReport {
    /// The fetch applied new remote content (fast-forward or merge).
    Pulled,
    /// Nothing new on the remote.
    UpToDate,
    /// A divergence was resolved by keeping this device's local content;
    /// the success classification marks the vault Dirty so the next cycle
    /// pushes the merge commit nothing has pushed yet.
    KeptLocal,
    /// No active sync (no remote configured), or the vault switched or
    /// locked while the pull ran.
    Idle,
    /// A conflict is paused for manual resolution.
    Paused,
    /// Another sync cycle owns the vault, or the pull is still finishing.
    Busy,
    /// Uncommitted local content refused the pull.
    Skipped,
    Offline,
    AccessDenied,
    /// The pull ran and failed; details are in the daemon log.
    Error,
}

impl PullReport {
    /// Stable wire tag for the FFI and the mobile toast matrix.
    pub fn tag(&self) -> &'static str {
        match self {
            Self::Pulled => "pulled",
            Self::UpToDate => "up_to_date",
            Self::KeptLocal => "kept_local",
            Self::Idle => "idle",
            Self::Paused => "paused",
            Self::Busy => "busy",
            Self::Skipped => "skipped",
            Self::Offline => "offline",
            Self::AccessDenied => "access_denied",
            Self::Error => "error",
        }
    }

    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::Skipped => Some(SKIPPED_DETAIL),
            _ => None,
        }
    }
}

/// Fixed cause for the Skipped tag: the dirty-worktree refusal surfaces no
/// paths through the runtime seam, so the toast carries this sentence.
const SKIPPED_DETAIL: &str = "Pull skipped: uncommitted local changes are blocking the vault sync.";

fn wifi_only_blocked(g: &Inner) -> bool {
    g.nudge_wifi_only && g.nudge_network_metered
}

fn nudge_blocked(g: &Inner) -> bool {
    !g.nudge_sync_after_change || wifi_only_blocked(g)
}

/// Shared post-pull state transition for every pull-only surface (unlock,
/// focus, background loop, manual pull). One seam so a FSM change lands on
/// all of them: the frozen-dot wedge lived in exactly the divergence
/// between two inline copies of this logic. Returns (fresh, detail) —
/// fresh = the pull applied remote state (success bookkeeping).
fn apply_pull_outcome(
    g: &mut Inner,
    r: PullReport,
    facts: PullFacts,
    paused: &std::sync::atomic::AtomicBool,
) -> (bool, Option<String>) {
    match r {
        PullReport::Pulled | PullReport::UpToDate | PullReport::KeptLocal => {
            g.access_denied_streak = 0;
            g.last_sync = Some(now_secs());
            g.last_error = None;
            if matches!(r, PullReport::Pulled | PullReport::KeptLocal) {
                g.pull_seq = g.pull_seq.saturating_add(1);
            }
            // Unpushed commits (enrollment, offline commit, KeptLocal)
            // must transition to Dirty so the next slice runs a full
            // commit -> pull -> push cycle. Same for sweepable dirty
            // paths with an empty mutation queue: an internal writer
            // that skipped the nudge (migration, device-name sync)
            // leaves tracked meta paths modified with the remote quiet,
            // and nothing else ever escalates to the sweeping cycle —
            // the frozen-dot wedge. The full cycle converges either way:
            // admission commits what the role allows and restores what
            // it refuses; the empty-commit guard keeps a converged
            // nothing from shipping as a padded commit.
            if g.state != AutoSyncState::Syncing && g.state != AutoSyncState::NeedsDecision {
                let blocked = nudge_blocked(g);
                if g.pending > 0 || facts.needs_push || (facts.dirty && !blocked) {
                    g.state = AutoSyncState::Dirty;
                    if facts.dirty && !blocked && g.pending == 0 && !facts.needs_push {
                        g.sweeps = g.sweeps.saturating_add(1);
                    }
                } else if !(blocked && g.state == AutoSyncState::Dirty) {
                    g.state = AutoSyncState::Idle;
                }
            }
            (true, None)
        }
        PullReport::Offline => {
            g.state = AutoSyncState::Offline;
            (false, None)
        }
        PullReport::AccessDenied => {
            // The remote refuses this device's credentials. Keep the
            // state machine calm (Offline-like cadence) and let the
            // streak feed the removal-notice surface.
            g.access_denied_streak = g.access_denied_streak.saturating_add(1);
            g.state = AutoSyncState::Offline;
            AutoSyncHandle::record_failure(g, "remote refused access", None);
            (false, None)
        }
        PullReport::Skipped => {
            if nudge_blocked(g) {
                log::debug!("[autosync] pull skipped: dirty worktree; nudge policy blocks sync");
            } else {
                if g.state != AutoSyncState::Syncing && g.state != AutoSyncState::NeedsDecision {
                    g.state = AutoSyncState::Dirty;
                }
                log::debug!("[autosync] pull skipped: dirty worktree; scheduling sync cycle");
            }
            (false, Some(SKIPPED_DETAIL.to_string()))
        }
        PullReport::Paused => {
            if !facts.pending_conflicts.is_empty() {
                g.pending_conflicts = facts.pending_conflicts;
                g.state = AutoSyncState::NeedsDecision;
                paused.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            (false, None)
        }
        // Busy / Idle / Error: no transition — a cycle is in
        // flight, the guard fired, or the failure was recorded upstream.
        _ => (false, None),
    }
}

/// Snapshot of coordinator status, returned by the `sync.autosync_status` route.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoSyncStatus {
    /// Whether auto-sync is active for this vault (remote + provider connected).
    pub active: bool,
    pub state: AutoSyncState,
    /// Unix seconds of the last successful sync, if any.
    pub last_sync: Option<u64>,
    /// Number of mutations pending in the current debounce window.
    pub pending: u32,
    /// Count of conflicts auto-resolved (newest kept) since unlock.
    pub conflicts_resolved: u32,
    /// Consecutive pulls refused by the remote (auth-class failures).
    /// Reset to zero by any success. Feeds the removal notice.
    pub access_denied_streak: u32,
    /// Monotonic counter bumped whenever a background pull applies remote changes.
    #[serde(default)]
    pub pull_seq: u64,
    /// Monotonic counter of coordinator sweeps: Dirty escalations armed by
    /// sweepable dirty paths with an empty mutation queue (out-of-band
    /// writes a nudge never saw). Diagnostics visibility for the wedge
    /// class where a full cycle never ran.
    #[serde(default)]
    pub sweeps: u64,
}

/// Internal mutable state behind the handle lock.
struct Inner {
    /// Bumped on every nudge. A debounce task whose captured generation
    /// no longer matches is a stale timer: it exits instead of running a
    /// cycle. This replaces abort() — aborting a task that already passed
    /// its sleep would kill a cycle mid-flight while the spawn_blocking
    /// git work keeps running (C3 break).
    debounce_gen: u64,
    active: bool,
    /// ADR 0102: whether automatic/background sync (loop, debounce, focus,
    /// background flush, offline probe) is allowed. False on mobile free tier
    /// while keeping `active` true so manual `sync_now` still works.
    auto_enabled: bool,
    /// Host-pushed nudge gate (ADR 0130). Defaults keep desktop unconditional.
    nudge_sync_after_change: bool,
    nudge_wifi_only: bool,
    nudge_network_metered: bool,
    state: AutoSyncState,
    last_sync: Option<u64>,
    /// Unix seconds of the last focus-triggered pull attempt. Gates
    /// `nudge_focus_pull` alongside `last_sync` so repeated focus after a
    /// failed pull cannot hammer the remote or inflate `access_denied_streak`.
    last_focus_pull_attempt: Option<u64>,
    pending: u32,
    conflicts_resolved: u32,
    pull_seq: u64,
    sweeps: u64,
    /// Consecutive access-denied pulls (see [`PullReport::AccessDenied`]).
    access_denied_streak: u32,
    /// Last failed cycle: scrubbed reason + unix seconds. Cleared by any
    /// success. Diagnostics-only (AutoSyncStatus keeps its wire shape).
    last_error: Option<(String, i64)>,
    /// Unix ms of the last throttled registry `last_synced` persist.
    stamp_persist_ms: Option<u64>,
    /// Another device compacted the attachments line and this device
    /// has not run the guided resolution yet. While set, entry writes
    /// are refused and sync cycles pull without pushing, so the stale
    /// worktree blob copies cannot republish and undo the cleanup.
    line_rewrite_pending: std::sync::atomic::AtomicBool,
    /// The line tip this device last accepted, mirrored from the ack
    /// file VaultState owns, so the sync cycle can re-classify the line
    /// without touching VaultState's locks. None until the first
    /// attach_status/unlock wires it (the cycle then skips probing).
    line_ack_tip: Option<String>,
    /// Earliest instant the next downgrade retry may fire. Reset at the
    /// top of every fire_sync; set by the downgrade tail so the
    /// background loop retries at push cadence, not LOOP_SLICE_SECS.
    line_retry_at: Option<std::time::Instant>,
    /// Where to persist an adopted first-contact tip (same file
    /// VaultState writes). None until wired; adoption without a path is
    /// skipped rather than guessed.
    line_ack_path: Option<std::path::PathBuf>,
    /// Phase 2b: conflicts paused for field-level resolution. Populated when
    /// `run_sync_cycle` returns `NeedsDecision`; drained by `sync.conflict`
    /// (read) and `sync.conflict.resolve` (consume + finalize). Empty in all
    /// other states.
    pending_conflicts: Vec<baluard_core::sync::engine::PendingConflictState>,
    /// Device id captured at `activate` so `note_resolved` can re-arm the
    /// debounce push after a conflict drains without the route re-passing it.
    device_id: String,
    /// Device-privkey seal subkey (C1) captured at `activate`, dropped and
    /// zeroized on `deactivate`. Opens the sealed devkey file for commit
    /// signing; the subkey, never the KEK, lives here.
    devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Enrollment-proof verifier (self-proving roster extension) captured
    /// at `activate`; a plain verifying key, nothing secret. Threads
    /// root-keyed proof checks into background pulls.
    enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    /// Live debounce task. Replaced on each mutation (timer reset).
    debounce: Option<JoinHandle<()>>,
    /// Live background loop (pull + offline retry). One per coordinator.
    loop_handle: Option<JoinHandle<()>>,
    /// Bumped on shutdown so spawned tasks bail out.
    generation: u64,
}

/// Handle held by [`VaultState`](crate::state::VaultState). Cheap to clone
/// (wraps an `Arc<Mutex<Inner>>`); all mutation goes through the lock.
#[derive(Clone)]
pub struct AutoSyncHandle {
    vault_path: PathBuf,
    inner: Arc<Mutex<Inner>>,
    /// C3 fix: guards the on-disk repo so only ONE sync cycle runs at a time.
    /// Without this, a slow fetch (>5s debounce) overlapping a second debounce
    /// fire would run two cycles against the same .git index + worktree,
    /// racing index.lock / ref updates / checkout → corruption. try_lock'd in
    /// fire_sync and background_loop; the loser bails out cleanly.
    cycle_lock: Arc<tokio::sync::Mutex<()>>,
    /// Conflict-pause mirror for the P2P supervisor (no handle borrow):
    /// true while `state == NeedsDecision`. Advisory — a stale true just
    /// skips dial passes until the next transition refreshes it.
    paused_flag: Arc<std::sync::atomic::AtomicBool>,
    /// Bumped once per successful sync cycle (full cycle, pull-only, or
    /// background pull). The P2P supervisor subscribes to dial enrolled
    /// peers after every landed commit or pull (p2p-nodeid-discovery).
    cycle_success_tx: tokio::sync::watch::Sender<u64>,
}

/// Throttle window for persisting the registry `last_synced` stamp: the
/// registry file takes a global lock shared by every vault, so background
/// cycles may not rewrite it per pull.
const STAMP_PERSIST_GAP_MS: u64 = 60_000;

/// `true` when a registry persist is due (first ever, or the gap elapsed).
fn stamp_due(last_persist_ms: Option<u64>, now_ms: u64) -> bool {
    last_persist_ms.is_none_or(|t| now_ms.saturating_sub(t) >= STAMP_PERSIST_GAP_MS)
}

/// Pure over the passed registry so tests avoid the machine-global file.
/// Sets `last_synced = now` on `slug`'s entry; false when the slug is
/// unknown.
fn stamp_registry_entry(
    reg: &mut baluard_core::vault::registry::VaultRegistry,
    slug: &str,
) -> bool {
    let Some(entry) = reg.get_mut(slug) else {
        return false;
    };
    entry.last_synced = Some(now_secs());
    true
}

/// Best-effort registry stamp for a successful sync at `vault_path`: read
/// the vault's marker for the slug, set the machine-local registry entry's
/// `last_synced`, save. Returns whether the stamp landed. This is the
/// field the desktop sync-settings "Last synced" label reads; nothing else
/// writes it after setup.
pub fn stamp_last_synced(vault_path: &Path) -> bool {
    let marker = match baluard_core::vault::registry::BaluardMarker::read_from_vault(vault_path) {
        Ok(Some(m)) => m,
        _ => return false,
    };
    let mut reg = match baluard_core::vault::registry::VaultRegistry::load_locked() {
        Ok(r) => r,
        Err(_) => return false,
    };
    if !stamp_registry_entry(&mut reg, &marker.slug) {
        return false;
    }
    reg.save_locked().is_ok()
}

impl AutoSyncHandle {
    pub fn new(vault_path: &Path) -> Self {
        Self {
            vault_path: vault_path.to_path_buf(),
            cycle_success_tx: tokio::sync::watch::channel(0).0,
            inner: Arc::new(Mutex::new(Inner {
                active: false,
                auto_enabled: true,
                nudge_sync_after_change: true,
                nudge_wifi_only: false,
                nudge_network_metered: false,
                state: AutoSyncState::Idle,
                last_sync: None,
                last_focus_pull_attempt: None,
                pending: 0,
                conflicts_resolved: 0,
                pull_seq: 0,
                sweeps: 0,
                access_denied_streak: 0,
                last_error: None,
                stamp_persist_ms: None,
                line_rewrite_pending: std::sync::atomic::AtomicBool::new(false),
                line_ack_tip: None,
                line_retry_at: None,
                line_ack_path: None,
                pending_conflicts: Vec::new(),
                device_id: String::new(),
                devkey_seal: None,
                enroll_vk: None,
                debounce: None,
                debounce_gen: 0,
                loop_handle: None,
                generation: 0,
            })),
            cycle_lock: Arc::new(tokio::sync::Mutex::new(())),
            paused_flag: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Read-only status snapshot.
    pub async fn status(&self) -> AutoSyncStatus {
        let g = self.inner.lock().await;
        AutoSyncStatus {
            active: g.active,
            state: g.state,
            last_sync: g.last_sync,
            pending: g.pending,
            conflicts_resolved: g.conflicts_resolved,
            access_denied_streak: g.access_denied_streak,
            pull_seq: g.pull_seq,
            sweeps: g.sweeps,
        }
    }

    /// Whether the coordinator is active. Used by the status route to skip the
    /// blocking has_remote probe once activation has happened.
    pub async fn is_active(&self) -> bool {
        self.inner.lock().await.active
    }

    /// Unix seconds of the last sync that landed in THIS process. None
    /// until one does — `sync_status_json` maxes this against the persisted
    /// registry stamp so the label is right immediately and after restart.
    pub async fn last_sync_secs(&self) -> Option<u64> {
        self.inner.lock().await.last_sync
    }

    /// Last failed cycle (failure class, unix seconds; see
    /// diagnostics::error_class for the fixed vocabulary). Cleared by any
    /// success. Offline outcomes and timeouts record nothing here — they
    /// already show through `state` — so None means "no hard failure",
    /// not "healthy". Diagnostics-only surface: a vault that silently
    /// stops syncing reports WHY instead of only a stale `last_sync`.
    pub async fn last_error(&self) -> Option<(String, i64)> {
        self.inner.lock().await.last_error.clone()
    }

    fn record_failure(g: &mut Inner, what: &str, detail: Option<&str>) {
        let msg = match detail {
            Some(d) if !d.is_empty() => format!("{what}: {}", crate::diagnostics::error_class(d)),
            _ => what.to_string(),
        };
        g.last_error = Some((msg, now_secs() as i64));
    }

    /// Watch stream bumped once per successful sync cycle (see the field).
    pub fn subscribe_cycle_success(&self) -> tokio::sync::watch::Receiver<u64> {
        self.cycle_success_tx.subscribe()
    }

    /// Stamp a successful sync: advance the in-memory `last_sync` clock
    /// and, throttled, persist the registry `last_synced`. Best-effort —
    /// a registry failure never fails the cycle that earned the stamp.
    async fn record_success(&self) {
        let now_ms = now_secs() * 1000;
        let persist = {
            let mut g = self.inner.lock().await;
            g.last_sync = Some(now_ms / 1000);
            if stamp_due(g.stamp_persist_ms, now_ms) {
                g.stamp_persist_ms = Some(now_ms);
                true
            } else {
                false
            }
        };
        if persist {
            let p = self.vault_path.clone();
            let _ = tokio::task::spawn_blocking(move || stamp_last_synced(&p)).await;
        }
        self.cycle_success_tx
            .send_modify(|c| *c = c.wrapping_add(1));
    }

    /// Phase 2b: number of conflicts currently paused for user decision.
    /// Drives the `sync.conflict` route's count + the UI badge.
    pub async fn pending_conflict_count(&self) -> usize {
        self.inner.lock().await.pending_conflicts.len()
    }

    /// Record a raw, unclassified error line — diagnostics print it as-is.
    /// For errors the FFI layer would otherwise swallow (conflict detail
    /// fetches while NeedsDecision gates every cycle); never routed through
    /// record_failure, which collapses detail to a single class word.
    pub async fn record_raw_error(&self, msg: String) {
        let mut g = self.inner.lock().await;
        g.last_error = Some((msg, now_secs() as i64));
    }

    /// Phase 2b: clone the head pending conflict (for the `sync.conflict` route
    /// to surface masked details to the UI). None if no conflict is pending.
    /// Does NOT consume — the conflict stays until `note_resolved`.
    pub async fn peek_pending_conflict(
        &self,
    ) -> Option<baluard_core::sync::engine::PendingConflictState> {
        self.inner.lock().await.pending_conflicts.first().cloned()
    }

    /// Phase 2b: drop the head pending conflict and, if the queue is now empty,
    /// transition to Dirty so the next debounce cycle pushes the merge commit
    /// (written by `finalize_conflicts` in the route) AND any edits queued via
    /// `nudge` while the conflict was paused. If more conflicts remain queued,
    /// stay in `NeedsDecision` for the next one.
    pub async fn note_resolved(&self) {
        let mut g = self.inner.lock().await;
        if g.pending_conflicts.is_empty() {
            // Lock-all during conflict resolution drained the queue (or
            // closed the vault): nothing to pop.
            return;
        }
        g.pending_conflicts.remove(0);
        if g.pending_conflicts.is_empty() {
            if !g.active || !g.auto_enabled {
                g.state = AutoSyncState::Idle;
                self.clear_paused();
                return;
            }
            // Re-sync: the merge commit + any queued mutations. Going to Dirty
            // arms the debounce; pending (if any nudges landed) is preserved.
            g.state = AutoSyncState::Dirty;
            self.clear_paused();
            // Arm a fresh debounce so the push happens promptly.
            // Retire any pending timer by generation (never abort: the
            // task may already be inside fire_sync holding cycle_lock).
            g.debounce_gen = g.debounce_gen.wrapping_add(1);
            g.debounce.take();
            let me = self.clone();
            let gen_id = g.generation;
            // device_id is read from the vault in the route; nudge used it.
            // For the post-resolve push we reuse the stored device id on the
            // handle via a clone — see AutoSyncHandle.device_id (added below).
            let device_id = g.device_id.clone();
            let debounce_id = g.debounce_gen;
            g.debounce = Some(tokio::spawn(async move {
                tokio::time::sleep(tokio::time::Duration::from_secs(PUSH_DEBOUNCE_SECS)).await;
                {
                    let g = me.inner.lock().await;
                    if g.debounce_gen != debounce_id {
                        return;
                    }
                }
                me.fire_sync(device_id, gen_id, SYNC_OP_TIMEOUT).await;
            }));
        }
    }

    // ── Event-method surface (mobile lifecycle) ────────────────────────────
    //
    // Mobile hosts the coordinator WITHOUT a background tokio loop: the host
    // (Kotlin `ProcessLifecycleOwner` / iOS `SceneDelegate`) calls these event
    // methods from OS lifecycle hooks. The daemon keeps its `background_loop`;
    // both hosts drive the same `Inner` state machine, so there is ONE
    // implementation of the debounce / offline-retry / conflict-queue logic.
    //
    // Most events are thin wrappers over the existing daemon-side methods so
    // the mobile surface reads as lifecycle events rather than daemon
    // internals. See `docs/adr/0089-mobile-apps.md` §3.2/§3.5 and the Phase 0
    // Task #2 state-machine map.

    /// **`on_unlock`** — pull immediately after the vault unlocks so edits made
    /// on another device land before the user starts working. Mirrors the
    /// daemon's `VaultState::unlock` → `pull_only` hook.
    pub async fn on_unlock(&self, device_id: String) {
        let _ = self.pull_only(device_id).await;
    }

    /// **`on_mutation`** — arm (or re-arm) the 5s debounced push after a CRUD
    /// mutation. A burst of edits coalesces into one commit + one round-trip.
    /// Mirrors the daemon's post-CRUD `COVER_MUTATION_ACTIONS` hook.
    pub async fn on_mutation(&self, device_id: String) {
        self.nudge(device_id).await;
    }

    /// **`on_foreground`** — pull when the app regains focus, with a 10-minute
    /// guard so focus flicker collapses to one pull per 10 min.
    pub async fn on_foreground(&self, device_id: String) {
        self.nudge_focus_pull(device_id).await;
    }

    /// **`on_background`** — FLUSH any pending debounce push immediately. The
    /// OS suspends a backgrounded mobile process within seconds; if a user
    /// edits then backgrounds the app (the common case), the 5s debounce timer
    /// would be silently dropped and the edit would sit local-only. This fires
    /// the push NOW, bounded by the OS background-task budget. A Wi-Fi-only
    /// policy on a metered network skips the flush and leaves the vault Dirty
    /// so the policy-unblock path can re-arm it.
    ///
    /// Implementation notes (peer-reviewed, isolated session 2026-07-23):
    /// - `device_id` is read from `Inner` (set once at `activate`) rather
    ///   than passed in, because lifecycle hooks fire without device context.
    ///   `activate()` fixes `device_id` for the coordinator's lifetime; a
    ///   host that renames its device must `deactivate`/`activate` to update it.
    /// - The debounce `JoinHandle` is `abort()`ed to stop the now-redundant
    ///   timer from firing a second, unnecessary cycle later. The actual
    ///   double-flush guard is the `Inner.state` transition under the shared
    ///   `inner` mutex: once `fire_sync` flips `Dirty → Syncing` under the lock,
    ///   a racing timer-fire observes `state != Dirty` and returns early.
    ///   `abort()` keeps the work clean; `cycle_lock` (try_lock, loser bails)
    ///   is the belt-and-suspenders against `background_loop`'s independent pull.
    /// - This call uses a SHORTER timeout ([`BG_FLUSH_TIMEOUT`]) than the
    ///   debounce path because the shared [`SYNC_OP_TIMEOUT`] (60s) is a
    ///   desktop-scale bound that can exceed Android's `goAsync` budget.
    ///   A kill mid-flush leaves the edit local (commit-pull-push ordering
    ///   guarantees no corruption); the next `on_unlock` / `on_foreground`
    ///   pull catches it.
    /// - Idempotent on no-op: if nothing is pending (state != Dirty) this is a
    ///   cheap lock-check + return.
    pub async fn on_background(&self) {
        let (device_id, generation) = {
            let mut g = self.inner.lock().await;
            if !g.active
                || !g.auto_enabled
                || g.state != AutoSyncState::Dirty
                || wifi_only_blocked(&g)
            {
                return;
            }
            // Explicit cancel (amendment #1): don't race the timer.
            if let Some(h) = g.debounce.take() {
                h.abort();
            }
            (g.device_id.clone(), g.generation)
        };
        self.fire_sync(device_id, generation, BG_FLUSH_TIMEOUT)
            .await;
    }

    /// **`pull_now`** — user-initiated pull (pull-to-refresh, "Sync now"). No
    /// debounce, no commit/push: just reconcile remote changes.
    pub async fn pull_now(&self, device_id: String) -> PullReport {
        self.pull_now_detailed(device_id).await.0
    }

    /// Pull with the scrubbed failure cause, for surfaces that show the
    /// user why a sync failed instead of a bare tag.
    pub async fn pull_now_detailed(&self, device_id: String) -> (PullReport, Option<String>) {
        self.pull_only_detailed(device_id).await
    }

    /// Manual full reconcile — the user-visible sync button: commit
    /// admitted dirty paths, pull, push (the invariant order). Pull-only
    /// here could never honor the button's promise: an out-of-band dirty
    /// file (a writer that skipped the nudge) would stay pending forever
    /// while the button reported success. Guards the NeedsDecision pause
    /// like every repo-touching path; returns the outcome for the toast.
    pub async fn sync_now_detailed(&self, device_id: String) -> (PullReport, Option<String>) {
        {
            let mut g = self.inner.lock().await;
            if !g.active {
                return (PullReport::Idle, None);
            }
            if g.state == AutoSyncState::NeedsDecision {
                log::debug!("[autosync] sync_now skipped: conflict paused (NeedsDecision)");
                return (PullReport::Paused, None);
            }
            // A cycle in flight owns the state machine; clobbering Syncing
            // with Dirty would let the in-flight outcome stomp this nudge.
            if g.state == AutoSyncState::Syncing {
                return (PullReport::Busy, None);
            }
            // Ride the mutation path: the cycle sweeps queued edits AND
            // any dirty paths admission can carry.
            g.pending = g.pending.saturating_add(1);
            g.state = AutoSyncState::Dirty;
        }
        let generation = {
            let g = self.inner.lock().await;
            g.generation
        };
        let report = self.fire_sync(device_id, generation, SYNC_OP_TIMEOUT).await;
        let g = self.inner.lock().await;
        let detail = match &g.last_error {
            Some((msg, _)) if report == PullReport::Error => Some(msg.clone()),
            _ => None,
        };
        (report, detail)
    }

    /// **`offline_tick`** — host-scheduled 30s connectivity probe while the
    /// vault is `Offline` AND the app is foregrounded. This is the one piece
    /// of `background_loop` mobile MUST reproduce: the loop polls every 30s
    /// while Offline until back online, and without a background task mobile
    /// must drive that probe explicitly from its foreground lifecycle. On a
    /// successful pull the state settles to `Idle`; on continued failure it
    /// stays `Offline`. No-op if not Offline (avoids redundant pulls).
    pub async fn offline_tick(&self, device_id: String) {
        let offline = {
            let g = self.inner.lock().await;
            g.active && g.auto_enabled && g.state == AutoSyncState::Offline
        };
        if offline {
            let _ = self.pull_only(device_id).await;
        }
    }

    /// **`on_conflict`** — peek the head conflict paused for user decision
    /// (masked, no secrets). None if no conflict is pending. Used by the mobile
    /// conflict-resolution UI to surface the `ConflictResolutionPanel`.
    pub async fn on_conflict(&self) -> Option<baluard_core::sync::engine::PendingConflictState> {
        self.peek_pending_conflict().await
    }

    /// Activate the coordinator (remote configured + provider connected).
    /// Starts the background pull/offline loop. Idempotent.
    ///
    /// `device_id` is captured here and reused by `note_resolved` and
    /// `on_background` (lifecycle hooks fire without device context). It is
    /// fixed for the coordinator's lifetime; a host that renames its device
    /// must `deactivate`/`activate` to update it (peer review 2026-07-23).
    pub(crate) async fn activate(
        &self,
        device_id: String,
        devkey_seal: Option<zeroize::Zeroizing<[u8; 32]>>,
        enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    ) {
        let mut g = self.inner.lock().await;
        if g.active {
            return;
        }
        g.active = true;
        g.device_id = device_id.clone();
        g.devkey_seal = devkey_seal;
        g.enroll_vk = enroll_vk;
        g.state = if g.pending_conflicts.is_empty() {
            AutoSyncState::Idle
        } else {
            AutoSyncState::NeedsDecision
        };
        if g.auto_enabled {
            let me = self.clone();
            let gen_id = g.generation;
            g.loop_handle = Some(tokio::spawn(async move {
                me.background_loop(device_id, gen_id).await;
            }));
        }
    }

    /// Enable or disable automatic/background sync without tearing down
    /// `active` or key material, so manual `sync_now` keeps working on the
    /// free tier while background loops and triggers stop immediately.
    pub async fn set_auto_enabled(&self, enabled: bool) {
        let mut g = self.inner.lock().await;
        g.auto_enabled = enabled;
        if !enabled {
            g.debounce_gen = g.debounce_gen.wrapping_add(1);
            if let Some(h) = g.debounce.take() {
                h.abort();
            }
            if let Some(h) = g.loop_handle.take() {
                h.abort();
            }
        } else if g.active && g.loop_handle.is_none() {
            let me = self.clone();
            let device_id = g.device_id.clone();
            let gen_id = g.generation;
            g.loop_handle = Some(tokio::spawn(async move {
                me.background_loop(device_id, gen_id).await;
            }));
        }
    }

    /// Mobile pushes its sync-after-change and Wi-Fi-only settings plus live
    /// network metering (ADR 0130). Defaults keep the desktop daemon
    /// unconditional. `sync_after_change` gates automatic arming; `wifi_only`
    /// also gates the background flush on metered networks. Explicit syncs
    /// stay ungated.
    pub async fn set_nudge_policy(
        &self,
        sync_after_change: bool,
        wifi_only: bool,
        network_metered: bool,
    ) {
        let mut g = self.inner.lock().await;
        let was_blocked = nudge_blocked(&g);
        g.nudge_sync_after_change = sync_after_change;
        g.nudge_wifi_only = wifi_only;
        g.nudge_network_metered = network_metered;
        let now_blocked = nudge_blocked(&g);
        let debounce_idle = g.debounce.as_ref().is_none_or(|h| h.is_finished());
        if was_blocked
            && !now_blocked
            && g.active
            && g.auto_enabled
            && g.state == AutoSyncState::Dirty
            && debounce_idle
        {
            let device_id = g.device_id.clone();
            self.arm_debounce(&mut g, device_id);
        }
    }

    /// Test-only: force the coordinator into a given state. Used to exercise
    /// guard logic (e.g. the `NeedsDecision` short-circuit in `pull_only`)
    /// that depends on state a unit test cannot otherwise reach without a
    /// real two-device git fixture. NOT part of the public API.
    #[cfg(test)]
    pub(crate) async fn force_state_for_test(&self, state: AutoSyncState) {
        self.inner.lock().await.state = state;
    }

    /// Deactivate (provider disconnected or vault locked). Cancels all timers.
    ///
    /// Clears `pending_conflicts` so `state` and the queue never disagree
    /// (review fix: pre-fix, deactivate reset state to Idle but left
    /// pending_conflicts populated, so a lock_all on window-blur mid-conflict
    /// desynced them — the panel never re-surfaced (state != NeedsDecision)
    /// and the next CRUD's commit tripped write_tree on the still-unmerged
    /// index, silently wedging auto-sync). The on-disk merge conflict is NOT
    /// touched here; the next activate + sync cycle re-detects it and
    /// re-surfaces it as NeedsDecision.
    /// Refresh the enrollment-proof verifier after a Root Key rotation:
    /// background pulls keep refusing new-epoch proofs until this lands.
    pub async fn refresh_enroll_vk(
        &self,
        enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    ) {
        let mut g = self.inner.lock().await;
        if g.active {
            g.enroll_vk = enroll_vk;
        }
    }

    /// Pause autosync with pending conflicts from an out-of-band sync cycle.
    pub(crate) async fn pause_for_conflicts(
        &self,
        pending: Vec<baluard_core::sync::engine::PendingConflictState>,
    ) {
        let mut g = self.inner.lock().await;
        if pending.is_empty() {
            return;
        }
        g.pending_conflicts = pending;
        g.state = AutoSyncState::NeedsDecision;
    }

    pub async fn deactivate(&self) {
        let mut g = self.inner.lock().await;
        g.generation = g.generation.wrapping_add(1);
        g.active = false;
        g.state = AutoSyncState::Idle;
        self.clear_paused();
        g.pending = 0;
        // A fresh session starts with a clean slate: a denial streak or focus
        // cooldown from the previous unlock must not survive a lock/relock.
        g.access_denied_streak = 0;
        g.last_focus_pull_attempt = None;
        g.pending_conflicts.clear();
        // C1: the Zeroizing seal subkey wipes itself on drop.
        g.devkey_seal = None;
        g.enroll_vk = None;
        if let Some(h) = g.debounce.take() {
            h.abort();
        }
        if let Some(h) = g.loop_handle.take() {
            h.abort();
        }
    }

    /// Phase 2b review fix: serialize repo-touching conflict operations
    /// (decrypt/merge/finalize) against the same `cycle_lock` the sync cycle
    /// uses. The `sync.conflict` route is polled every 10s AND fired on
    /// window focus/visibility, so two overlapping polls could race
    /// `finalize_conflicts`'s HEAD-tip guard (check-then-act without a lock).
    /// Routing through the cycle lock makes the guard a real mutual-exclusion
    /// guarantee. Returned guard is held across the conflict op's
    /// `spawn_blocking` (mirrors fire_sync / pull_only).
    /// Owned-guard variant for callers that must move the guard into a
    /// spawn_blocking closure (a stack-local guard would drop on timeout
    /// while the git op keeps running).
    /// Flip the pending line-rewrite state. Set by `attach_status`
    /// when the fetched line tip is a rewrite this device has not
    /// resolved; cleared by the guided resolution.
    /// Enrollment-proof verifier captured at activate, for callers
    /// running pull paths outside the normal cycle (guided resolution).
    pub async fn enroll_verify_key_snapshot(
        &self,
    ) -> Option<baluard_core::sync::engine::EnrollVerifyKey> {
        self.inner.lock().await.enroll_vk
    }

    /// Wire the line-ack context so sync cycles can classify the line:
    /// the ack tip VaultState read, plus the file path cycles should
    /// adopt a first-contact baseline into.
    pub async fn set_line_ack_context(
        &self,
        path: Option<std::path::PathBuf>,
        tip: Option<String>,
    ) {
        let mut g = self.inner.lock().await;
        g.line_ack_path = path;
        g.line_ack_tip = tip;
    }

    pub async fn set_line_rewrite_pending(&self, pending: bool) {
        self.inner
            .lock()
            .await
            .line_rewrite_pending
            .store(pending, std::sync::atomic::Ordering::SeqCst);
    }

    /// True while an unresolved line rewrite blocks writes and pushes.
    pub async fn line_rewrite_pending(&self) -> bool {
        self.inner
            .lock()
            .await
            .line_rewrite_pending
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The typed refusal for vault-mutating routes while a line
    /// rewrite is pending. The message is matched by the desktop
    /// ERROR_PATTERNS and the mobile contains-arm, so wording is
    /// load-bearing.
    pub async fn ensure_line_synced(&self) -> Result<(), String> {
        if self.line_rewrite_pending().await {
            return Err(
                "Get the latest updates before making changes: another device cleaned up shared storage."
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Pause mirror for the P2P supervisor context.
    pub fn paused_flag(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.paused_flag)
    }

    fn clear_paused(&self) {
        self.paused_flag
            .store(false, std::sync::atomic::Ordering::Relaxed);
    }

    pub async fn cycle_lock_owned(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.cycle_lock).lock_owned().await
    }

    pub async fn cycle_lock_guard(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.cycle_lock.lock().await
    }

    /// Immediate pull-only sync (fetch + merge, no commit/push). Used by the
    /// unlock path to reconcile remote changes the moment the vault opens, and
    /// as the shared body of the focus trigger. Respects the cycle_lock so it
    /// can't race a debounce push. No-op if inactive or a cycle is in flight.
    pub async fn pull_only_detailed(&self, device_id: String) -> (PullReport, Option<String>) {
        let (generation, devkey_seal, enroll_vk, _discard_stale) = {
            let g = self.inner.lock().await;
            if !g.active {
                return (PullReport::Idle, None);
            }
            // NeedsDecision guard (peer review 2026-07-23):
            // `nudge` and `background_loop` both refuse to touch the repo while
            // a conflict is paused for field-level resolution — the index/
            // worktree are mid-merge and a pull now would race the resolution
            // (corruption risk). `pull_only` previously lacked this guard.
            // Task #2's event surface added new public, host-triggerable entry
            // points to it (`pull_now`, `offline_tick`, `on_unlock`), widening
            // the exposure. Same guard as the other two repo-touching paths.
            if g.state == AutoSyncState::NeedsDecision {
                log::debug!("[autosync] pull_only skipped: conflict paused (NeedsDecision)");
                return (PullReport::Paused, None);
            }
            (
                g.generation,
                g.devkey_seal.clone(),
                g.enroll_vk,
                g.pending_conflicts.is_empty(),
            )
        };
        // Don't race a debounce push or another cycle: the owned try-lock
        // below bails (safe: an in-flight pull cycle includes a pull).
        let vault_path = self.vault_path.clone();
        // Owned guard (B7-05): a timeout must not free the cycle lock
        // while the un-cancellable git pull is still running.
        let lock_guard = match Arc::clone(&self.cycle_lock).try_lock_owned() {
            Ok(g) => g,
            Err(_) => return (PullReport::Busy, None),
        };
        // Re-read with the cycle lock held: a cycle ending in this window
        // can pause a pending set the stale-merge recovery must not wipe.
        let discard_stale = {
            let g = self.inner.lock().await;
            if !g.active || g.generation != generation {
                return (PullReport::Idle, None);
            }
            if g.state == AutoSyncState::NeedsDecision {
                return (PullReport::Paused, None);
            }
            g.pending_conflicts.is_empty()
        };
        let outcome = tokio::time::timeout(
            SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let _cycle_guard = lock_guard;
                run_pull_only_with_pending(
                    &vault_path,
                    &device_id,
                    devkey_seal.as_deref(),
                    enroll_vk,
                    discard_stale,
                )
            }),
        )
        .await;
        let mut g = self.inner.lock().await;
        if !g.active || g.generation != generation {
            return (PullReport::Idle, None);
        }
        // Scrubbed human-readable cause for the FFI surface; the bare tag
        // alone once left the mobile toast guessing (2026-11-13 incident).
        let (report, detail, fresh) = match outcome {
            Ok(Ok(Ok((r, facts)))) => {
                let (fresh, detail) = apply_pull_outcome(&mut g, r, facts, &self.paused_flag);
                (r, detail, fresh)
            }
            Ok(Ok(Err(ref e))) => {
                let detail = Some(baluard_core::sync::credentials::scrub_git_error(e));
                Self::record_failure(&mut g, "pull failed", detail.as_deref());
                (PullReport::Error, detail, false)
            }
            Ok(Err(ref e)) => {
                let detail = Some(baluard_core::sync::credentials::scrub_git_error(&format!(
                    "sync task failed: {e}"
                )));
                Self::record_failure(&mut g, "pull failed", detail.as_deref());
                (PullReport::Error, detail, false)
            }
            Err(_) => {
                // SYNC_OP_TIMEOUT: the pull is still running; the next
                // tick retries once the cycle lock frees.
                (PullReport::Busy, None, false)
            }
        };
        drop(g);
        if fresh {
            self.record_success().await;
        }
        (report, detail)
    }

    /// Detail-free wrapper for callers that only classify the outcome.
    pub async fn pull_only(&self, device_id: String) -> PullReport {
        self.pull_only_detailed(device_id).await.0
    }

    /// True while a conflict is paused for field-level resolution. The raw
    /// sync routes (desktop Push/Pull buttons, CLI) bypass the coordinator
    /// and must check this before touching the repo — the index/worktree
    /// are mid-merge and a pull or push now would race the resolution.
    pub async fn is_paused(&self) -> bool {
        let g = self.inner.lock().await;
        g.state == AutoSyncState::NeedsDecision
    }

    fn focus_pull_due_locked(g: &Inner, now: u64) -> bool {
        if !g.active || !g.auto_enabled {
            return false;
        }
        let recent = |t: u64| now.saturating_sub(t) < FOCUS_PULL_MIN_GAP_SECS;
        !g.last_sync.is_some_and(recent) && !g.last_focus_pull_attempt.is_some_and(recent)
    }

    /// Whether a focus-triggered pull would run right now. Lets callers skip
    /// pre-flight work (e.g. token refresh) when inactive or in cooldown.
    pub async fn focus_pull_due(&self) -> bool {
        let g = self.inner.lock().await;
        Self::focus_pull_due_locked(&g, now_secs())
    }

    /// Focus-triggered pull. Silently skips if the last sync or focus-pull
    /// attempt was within [`FOCUS_PULL_MIN_GAP_SECS`], so rapid focus flicker
    /// (including after failures) doesn't spam the remote or inflate
    /// `access_denied_streak`. Otherwise delegates to [`pull_only`]. Called
    /// from the desktop's window-focus / visibilitychange hooks via the
    /// `sync.autosync_nudge_pull` IPC route.
    pub async fn nudge_focus_pull(&self, device_id: String) {
        {
            let mut g = self.inner.lock().await;
            let now = now_secs();
            if !Self::focus_pull_due_locked(&g, now) {
                return;
            }
            g.last_focus_pull_attempt = Some(now);
        }
        let _ = self.pull_only(device_id).await;
    }

    /// Arm a fresh 5s debounce. The caller holds `inner` and already checked
    /// `active`, `auto_enabled`, and the nudge policy. The timer re-checks the
    /// generation and policy before firing.
    fn arm_debounce(&self, g: &mut Inner, device_id: String) {
        g.debounce_gen = g.debounce_gen.wrapping_add(1);
        let me = self.clone();
        let gen_id = g.generation;
        let debounce_id = g.debounce_gen;
        g.debounce = Some(tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(PUSH_DEBOUNCE_SECS)).await;
            // Generation mismatch = a newer nudge replaced this timer.
            {
                let g = me.inner.lock().await;
                if g.debounce_gen != debounce_id || nudge_blocked(&g) {
                    return;
                }
            }
            me.fire_sync(device_id, gen_id, SYNC_OP_TIMEOUT).await;
        }));
    }

    /// Arm (or re-arm) the push debounce. Called after every successful vault
    /// mutation. The pending counter accumulates so the UI can show "3 changes
    /// syncing".
    pub async fn nudge(&self, device_id: String) {
        let mut g = self.inner.lock().await;
        if !g.active || !g.auto_enabled {
            return;
        }
        // Phase 2b: if a conflict is paused for decision, DO NOT clobber the
        // state or arm the debounce — the repo is mid-merge (index/worktree
        // in conflict) and a cycle now would race the resolution. Queue the
        // mutation via `pending`; the resolution path transitions to Dirty
        // after draining so the new edit syncs on the next cycle.
        if g.state == AutoSyncState::NeedsDecision {
            g.pending = g.pending.saturating_add(1);
            return;
        }
        if nudge_blocked(&g) {
            return;
        }
        g.pending = g.pending.saturating_add(1);
        g.state = AutoSyncState::Dirty;
        self.arm_debounce(&mut g, device_id);
    }

    /// Run one pull → merge → push cycle. Called from the debounce timer and
    /// from the background loop on its pull cadence.
    ///
    /// `timeout` bounds the `spawn_blocking` git work for THIS call only. The
    /// debounce and post-resolve paths pass [`SYNC_OP_TIMEOUT`] (60s, the
    /// desktop-scale default); the background-flush path ([`Self::on_background`])
    /// passes a shorter budget ([`BG_FLUSH_TIMEOUT`]) so a mobile OS
    /// background-task kill doesn't leak the pool thread against a 60s wall.
    /// Returns the outcome as a pull report so manual sync can toast it.
    async fn fire_sync(
        &self,
        device_id: String,
        generation: u64,
        timeout: std::time::Duration,
    ) -> PullReport {
        // A pending line rewrite downgrades this cycle to pull-only:
        // pushing would republish the stale worktree blob copies the
        // compaction removed, so the push waits for the guided
        // resolution. Pulls stay allowed (reads, and the resolution
        // itself pulls).
        let rewrite_pending;
        let ack_ctx;
        let queued;
        let (devkey_seal, enroll_vk, _discard_stale) = {
            let mut g = self.inner.lock().await;
            if !g.active || g.generation != generation {
                return PullReport::Idle;
            }
            rewrite_pending = g
                .line_rewrite_pending
                .load(std::sync::atomic::Ordering::SeqCst);
            g.line_retry_at = None;
            ack_ctx = (g.line_ack_tip.clone(), g.line_ack_path.clone());
            queued = g.pending;
            // While the rewrite gate is up the push leg is dropped, so
            // the queued edits must stay queued: zeroing pending here
            // would strand them uncommitted AND invisible to the UI.
            if !rewrite_pending {
                g.pending = 0;
            }
            g.state = AutoSyncState::Syncing;
            (
                g.devkey_seal.clone(),
                g.enroll_vk,
                g.pending_conflicts.is_empty(),
            )
        };

        // C3: the cycle guard lives INSIDE the spawn_blocking closure —
        // spawn_blocking work cannot be cancelled, so a timeout must not
        // free the lock while the git op is still running. The guard is
        // never held across an await here (moved straight into the
        // closure), keeping the future Send.
        // OwnedMutexGuard: 'static + Send, so it can live inside the
        // spawn_blocking closure (a borrowed MutexGuard could not).
        let lock_guard = match Arc::clone(&self.cycle_lock).try_lock_owned() {
            Ok(g) => g,
            Err(_) => {
                // Another cycle (unlock pull, focus pull, conflict op)
                // holds the lock. Go back to Dirty — the background loop
                // polls for exactly this state and retries, so the edit
                // must not strand on a lost race.
                let mut g = self.inner.lock().await;
                if g.active && g.generation == generation {
                    g.state = AutoSyncState::Dirty;
                }
                return PullReport::Busy;
            }
        };

        // Re-read with the cycle lock held: a cycle ending in this window
        // can pause a pending set the stale-merge recovery must not wipe.
        let discard_stale = {
            let g = self.inner.lock().await;
            if !g.active || g.generation != generation {
                return PullReport::Idle;
            }
            if g.state == AutoSyncState::NeedsDecision {
                return PullReport::Paused;
            }
            g.pending_conflicts.is_empty()
        };

        let mut synced = false;
        let outcome = tokio::time::timeout(
            timeout,
            tokio::task::spawn_blocking({
                let vault_path = self.vault_path.clone();
                move || {
                    let _cycle_guard = lock_guard;
                    // Re-classify the line at cycle time so a compaction
                    // landing mid-session is caught here, not only at the
                    // next attach_status poll. Conservative union: the
                    // stale flag OR a fresh rewrite both drop the push.
                    let mut downgrade = rewrite_pending;
                    let mut fresh_pending: Option<bool> = None;
                    let mut adopt = None;
                    if ack_ctx.0.is_some() || ack_ctx.1.is_some() || downgrade {
                        match classify_line_rewrite(
                            &vault_path,
                            &device_id,
                            devkey_seal.as_deref(),
                            ack_ctx.0.as_deref(),
                            ack_ctx.1.as_deref(),
                        ) {
                            Ok((fresh, adopted)) => {
                                downgrade = downgrade || fresh;
                                fresh_pending = Some(fresh);
                                adopt = adopted;
                            }
                            Err(ref e) => {
                                log::warn!("[autosync] line classification failed: {e}")
                            }
                        }
                    }
                    let out = if downgrade {
                        // Pull without pushing (stale blob copies would
                        // republish); the tail keeps the queue and never
                        // reports synced.
                        match run_pull_only_with_pending(
                            &vault_path,
                            &device_id,
                            devkey_seal.as_deref(),
                            enroll_vk,
                            discard_stale,
                        ) {
                            Ok((PullReport::Paused, facts)) => Ok(SyncOutcome::NeedsDecision {
                                pending: facts.pending_conflicts,
                            }),
                            Ok((PullReport::Offline, _)) => Ok(SyncOutcome::Offline),
                            Ok((PullReport::AccessDenied, _)) => {
                                Err("remote refused access".to_string())
                            }
                            Ok(_) => Ok(SyncOutcome::Synced { conflicts: 0 }),
                            Err(e) => Err(e),
                        }
                    } else {
                        run_sync_cycle(
                            &vault_path,
                            &device_id,
                            devkey_seal.as_deref(),
                            enroll_vk,
                            discard_stale,
                        )
                    };
                    (out, downgrade, fresh_pending, adopt)
                }
            }),
        )
        .await;

        let mut g = self.inner.lock().await;
        if !g.active || g.generation != generation {
            return PullReport::Idle;
        }
        // Timeout / join failure keeps the conservative flag value.
        let (downgraded, fresh_pending, adopted) = match &outcome {
            Ok(Ok((_, dg, fp, ad))) => (*dg, *fp, ad.clone()),
            _ => (rewrite_pending, None, None),
        };
        if let Some(tip) = adopted {
            g.line_ack_tip = Some(tip);
        }
        // The fresh classification is authoritative when it answered:
        // arm on a new rewrite, and self-heal a stale flag it cleared.
        if let Some(fresh) = fresh_pending {
            g.line_rewrite_pending
                .store(fresh, std::sync::atomic::Ordering::SeqCst);
        }
        if downgraded {
            // Honest downgrade: the push leg was dropped, so the queued
            // edits stay queued (Dirty) and last_sync does NOT advance —
            // reporting synced here would strand unpushed changes behind
            // an "All synced" UI.
            g.pending = queued;
            g.state = AutoSyncState::Dirty;
            // Back off the retry to push cadence: with state left Dirty
            // and no timer, the background loop's slice check refires
            // every LOOP_SLICE_SECS and hammers the network while the
            // gate is up. (Spawning the next fire_sync from here is not
            // an option — a recursive future is never Send.)
            g.line_retry_at = Some(
                std::time::Instant::now() + std::time::Duration::from_secs(PUSH_DEBOUNCE_SECS),
            );
            drop(g);
            return PullReport::Skipped;
        }
        let report;
        match outcome {
            Ok(Ok((Ok(SyncOutcome::Synced { conflicts }), _, _, _))) => {
                synced = true;
                // A successful full cycle (manual sync, mutation push) is
                // proof the remote accepts this device: clear the streak
                // here too, not only on background pulls (review F6).
                g.access_denied_streak = 0;
                g.conflicts_resolved = g.conflicts_resolved.saturating_add(conflicts);
                g.last_sync = Some(now_secs());
                g.last_error = None;
                // A mutation during the cycle re-set Dirty: keep it (the
                // armed debounce pushes the new edit) instead of Idle.
                if g.pending == 0 {
                    g.state = AutoSyncState::Idle;
                }
                report = PullReport::UpToDate;
                // P5b: the cycle wrote cipher files through the engine,
                // bypassing VaultHandle's index-rebuild hooks. Invalidate the
                // local-only index (keyless) so the next list rebuilds.
                baluard_core::sync::engine::SyncEngine::invalidate_local_index(&self.vault_path);
            }
            Ok(Ok((Ok(SyncOutcome::Offline), _, _, _))) => {
                g.state = AutoSyncState::Offline;
                report = PullReport::Offline;
            }
            Ok(Ok((Ok(SyncOutcome::NeedsDecision { pending }), _, _, _))) => {
                // Phase 2b: hold the paused conflicts and surface to the UI.
                // The background loop and debounce must NOT fire while the repo
                // is mid-merge; they resume once the queue drains via
                // sync.conflict.resolve. last_sync is NOT advanced (the cycle
                // did not complete).
                g.pending_conflicts = pending;
                g.state = AutoSyncState::NeedsDecision;
                report = PullReport::Paused;
            }
            Ok(Ok((Err(ref e), _, _, _))) => {
                Self::record_failure(
                    &mut g,
                    "sync failed",
                    Some(&baluard_core::sync::credentials::scrub_git_error(
                        &e.to_string(),
                    )),
                );
                log::warn!("[autosync] sync cycle failed: {e}");
                // Reset the FSM: leaving Syncing here killed the background
                // pull cadence forever (the loop only pulls from Idle or
                // Offline). Mirror the downgrade arm: pending was zeroed at
                // cycle start, so the pre-cycle queued count is what stays
                // queued and keeps a Dirty retry (Idle would strand the
                // edits until the next mutation).
                g.pending = queued;
                g.state = if g.pending > 0 {
                    AutoSyncState::Dirty
                } else {
                    AutoSyncState::Idle
                };
                report = PullReport::Error;
            }
            Ok(Err(ref e)) => {
                Self::record_failure(
                    &mut g,
                    "sync failed",
                    Some(&baluard_core::sync::credentials::scrub_git_error(&format!(
                        "{e}"
                    ))),
                );
                log::warn!("[autosync] sync task failed: {e}");
                g.pending = queued;
                g.state = if g.pending > 0 {
                    AutoSyncState::Dirty
                } else {
                    AutoSyncState::Idle
                };
                report = PullReport::Error;
            }
            _ => {
                // SYNC_OP_TIMEOUT: do not go offline unless run_sync_cycle
                // mapped it to Offline (handled above). Stay Idle so the next
                // mutation retries. L1 fix: do NOT advance last_sync on
                // error, or the UI would falsely show "All synced". The
                // timeout case stops a hung git2 op (no libgit2 transport
                // timeout) from leaking the pool thread.
                if g.pending == 0 {
                    g.state = AutoSyncState::Idle;
                }
                report = PullReport::Error;
            }
        }
        drop(g);
        if synced {
            self.record_success().await;
        }
        report
    }

    /// Long-running background loop: periodic pull + offline retry.
    async fn background_loop(self, device_id: String, generation: u64) {
        loop {
            // Bail if deactivated.
            {
                let g = self.inner.lock().await;
                if !g.active || g.generation != generation {
                    return;
                }
            }

            // Sleep in slices so a state change (Offline during a long
            // idle sleep, or Dirty from a lost debounce race) is noticed
            // within LOOP_SLICE_SECS, not at the end of the full interval.
            let mut remaining = {
                let g = self.inner.lock().await;
                match g.state {
                    AutoSyncState::Offline => OFFLINE_POLL_SECS,
                    _ => PULL_INTERVAL_SECS,
                }
            };
            loop {
                if remaining == 0 {
                    break;
                }
                let slice = remaining.min(LOOP_SLICE_SECS);
                tokio::time::sleep(tokio::time::Duration::from_secs(slice)).await;
                remaining -= slice;
                // Dirty with no debounce task pending (a lost lock race, or
                // a nudge that arrived mid-cycle): retry the push now.
                {
                    let g = self.inner.lock().await;
                    if !g.active || g.generation != generation {
                        return;
                    }
                    // A debounce timer still armed means a fresh edit is
                    // coalescing; firing here would defeat the debounce.
                    // A pending line-rewrite retry deadline backs the
                    // retry off to push cadence while the gate is up.
                    if g.state == AutoSyncState::Dirty
                        && g.debounce.is_none()
                        && g.line_retry_at
                            .map(|t| std::time::Instant::now() >= t)
                            .unwrap_or(true)
                    {
                        drop(g);
                        self.fire_sync(device_id.clone(), generation, SYNC_OP_TIMEOUT)
                            .await;
                        break;
                    }
                }
            }

            {
                let g = self.inner.lock().await;
                if !g.active || g.generation != generation {
                    return;
                }
                // Only pull when idle or offline (retry). Skip Dirty/Syncing
                // (race a debounce push) and NeedsDecision (the index/worktree
                // are mid-merge from a paused conflict).
                if g.state != AutoSyncState::Idle && g.state != AutoSyncState::Offline {
                    continue;
                }
            }

            // Offline retry carrying an unpushed local commit must run the
            // FULL cycle instead of a pull: pull-only resolves a remote
            // conflict keep-local without asking, silently dropping the
            // remote edit made during the outage. The full cycle pauses
            // for a decision. Runs BEFORE the cycle lock: fire_sync takes
            // the lock itself.
            {
                let g = self.inner.lock().await;
                if !g.active || g.generation != generation {
                    return;
                }
                if g.state == AutoSyncState::Offline
                    && repo_needs_push(&self.vault_path, &device_id)
                {
                    drop(g);
                    self.fire_sync(device_id.clone(), generation, SYNC_OP_TIMEOUT)
                        .await;
                    continue;
                }
            }

            // C3 fix: acquire the cycle lock so the background pull can't run
            // concurrently with a debounce-triggered cycle on the same repo.
            // Owned guard (B7-05): a timeout must not free the lock while
            // the un-cancellable git pull is still running.
            let lock_guard = match Arc::clone(&self.cycle_lock).try_lock_owned() {
                Ok(g) => g,
                Err(_) => continue, // a sync cycle is in flight; try again next tick
            };

            // Pull-only cycle (no commit/push): just reconcile remote changes.
            // C1: read the devkey seal under the same lock as the liveness
            // check above it.
            let (devkey_seal, enroll_vk, discard_stale) = {
                let g = self.inner.lock().await;
                if !g.active || g.generation != generation {
                    return;
                }
                let discard_stale = g.pending_conflicts.is_empty();
                (g.devkey_seal.clone(), g.enroll_vk, discard_stale)
            };
            let vault_path = self.vault_path.clone();
            let dn = device_id.clone();
            let mut fresh = false;
            let outcome = tokio::time::timeout(
                SYNC_OP_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    let _cycle_guard = lock_guard;
                    run_pull_only_with_pending(
                        &vault_path,
                        &dn,
                        devkey_seal.as_deref(),
                        enroll_vk,
                        discard_stale,
                    )
                }),
            )
            .await;
            let mut g = self.inner.lock().await;
            if !g.active || g.generation != generation {
                return;
            }
            match outcome {
                Ok(Ok(Ok((r, facts)))) => {
                    let (f, _) = apply_pull_outcome(&mut g, r, facts, &self.paused_flag);
                    fresh = f;
                }
                Ok(Ok(Err(ref e))) => {
                    let detail = baluard_core::sync::credentials::scrub_git_error(e);
                    Self::record_failure(&mut g, "pull failed", Some(&detail));
                    log::warn!("[autosync] background pull failed: {e}")
                }
                Ok(Err(ref e)) => {
                    let detail = baluard_core::sync::credentials::scrub_git_error(&format!(
                        "pull task failed: {e}"
                    ));
                    Self::record_failure(&mut g, "pull failed", Some(&detail));
                    log::warn!("[autosync] background pull task failed: {e}")
                }
                Err(_) => {}
            }
            drop(g);
            if fresh {
                self.record_success().await;
            }
        }
    }
}

#[derive(Debug)]
enum SyncOutcome {
    Synced {
        conflicts: u32,
    },
    Offline,
    /// Phase 2b: a conflict was paused for field-level resolution. The repo
    /// is mid-merge (HEAD unchanged, index/worktree in conflict state); the
    /// coordinator holds `pending` and transitions to `NeedsDecision`.
    NeedsDecision {
        pending: Vec<baluard_core::sync::engine::PendingConflictState>,
    },
}

/// Error formatting for sync outcomes: a pending host-key observation rides
/// as the marker JSON so UIs can render the trust flow.
#[cfg(feature = "git-sync")]
fn format_sync_err(e: &baluard_core::error::BaluardError) -> String {
    baluard_core::sync::credentials::format_sync_error(e)
}

/// Blocking pull → merge → push. Returns the outcome + conflict count.
///
/// Network failures map to [`SyncOutcome::Offline`]; everything else is a
/// regular error.
#[cfg(feature = "git-sync")]
fn run_sync_cycle(
    vault_path: &Path,
    device_id: &str,
    devkey_seal: Option<&[u8; 32]>,
    enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    discard_stale: bool,
) -> Result<SyncOutcome, String> {
    use baluard_core::sync::engine::{ConflictResolution, SyncCycleOutcome, SyncEngine};

    let mut engine = SyncEngine::new(vault_path, device_id, devkey_seal);
    if let Some(vk) = enroll_vk {
        engine = engine.with_enroll_verify_key(vk);
    }
    let repo = engine.open_repo().map_err(|e| format!("{e}"))?;
    if discard_stale {
        engine
            .discard_stale_merge_state(&repo)
            .map_err(|e| format!("{e}"))?;
    }
    // Phase 2b: opt in to field-level resolution. On conflict, PAUSE the cycle
    // (no merge commit, no push) and surface the PendingConflictState to the
    // coordinator, which holds it for the UI. The daemon-side decrypt + merge
    // lands in 2b-2; today the resolver always pauses, and sync.conflict.resolve
    // picks the raw blob (local or remote bytes) per the user's verdict.
    match engine.run_sync_cycle_with_resolver(&repo, &mut |_| ConflictResolution::Pause) {
        Ok(SyncCycleOutcome::Synced { conflicts }) => Ok(SyncOutcome::Synced { conflicts }),
        Ok(SyncCycleOutcome::Offline) => Ok(SyncOutcome::Offline),
        Ok(SyncCycleOutcome::NeedsDecision { pending }) => {
            Ok(SyncOutcome::NeedsDecision { pending })
        }
        Err(e) => Err(format_sync_err(&e)),
    }
}

#[cfg(not(feature = "git-sync"))]
fn run_sync_cycle(
    _vault_path: &Path,
    _device_name: &str,
    _devkey_seal: Option<&[u8; 32]>,
    _enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    _discard_stale: bool,
) -> Result<SyncOutcome, String> {
    Err("git-sync feature disabled".into())
}

/// Pull-only (no commit/push). Used by the background loop to catch remote
/// edits and by the manual sync button. Returns the detailed PullReport;
/// Err(String) is an unexpected transport failure.
#[cfg(feature = "git-sync")]
/// Refresh the attachments-line classification from inside a sync
/// cycle: does this device's local ack still describe the remote line?
/// Returns (pending, adopt_tip) — pending gates the push leg; adopt_tip
/// is Some on first contact, where the current tip becomes the
/// baseline and must be persisted by the caller.
pub(crate) fn classify_line_rewrite(
    vault_path: &Path,
    device_id: &str,
    devkey_seal: Option<&[u8; 32]>,
    ack_tip: Option<&str>,
    ack_path: Option<&std::path::Path>,
) -> Result<(bool, Option<String>), String> {
    use baluard_core::sync::engine::SyncEngine;
    let engine = SyncEngine::new(vault_path, device_id, devkey_seal);
    let repo = engine.open_repo().map_err(|e| e.to_string())?;
    let status = engine
        .attachment_line_status(&repo, "origin", ack_tip)
        .map_err(|e| e.to_string())?;
    let pending = status.rewritten && !status.foreign;
    // First contact: adopt the current tip as the baseline so a LATER
    // compaction is detectable. Nothing to adopt when the line is
    // absent, foreign, or already acked.
    let adopt = if ack_tip.is_none() && !status.foreign {
        status.tip.clone()
    } else {
        None
    };
    if let (Some(tip), Some(path)) = (&adopt, ack_path) {
        // Same JSON shape write_line_ack uses — read_line_ack parses
        // {"tip": ...} and a raw string would poison every later read.
        let body = serde_json::json!({ "tip": tip }).to_string();
        if let Some(dir) = path.parent()
            && let Err(e) = std::fs::create_dir_all(dir)
        {
            log::warn!("[autosync] line ack dir create failed: {e}");
        }
        if let Err(e) = std::fs::write(path, body) {
            log::warn!("[autosync] line ack baseline write failed: {e}");
        }
    }
    Ok((pending, adopt))
}

/// Facts a pull computes about the repo beyond the report tag, so the
/// coordinator's post-pull transition sees the full picture.
#[derive(Debug, Default, Clone)]
pub(crate) struct PullFacts {
    /// Unpushed local commits (ahead of origin).
    needs_push: bool,
    /// Sweepable dirty paths exist: tracked meta/content files modified
    /// out-of-band (a writer that skipped the nudge — migration,
    /// device-name sync). Excludes device-local secret files, conflicted
    /// mid-merge entries, and bookkeeping.
    dirty: bool,
    /// Conflicts encountered during pull, held for user decision.
    pub(crate) pending_conflicts: Vec<baluard_core::sync::engine::PendingConflictState>,
}

#[cfg(feature = "git-sync")]
fn repo_needs_push(vault_path: &Path, _device_id: &str) -> bool {
    use baluard_core::sync::engine::SyncEngine;

    let Ok(repo) = git2::Repository::open(vault_path) else {
        return false;
    };
    let branch = SyncEngine::resolve_remote_branch(&repo, "origin");
    if branch.is_empty() {
        return false;
    }
    let Some(local_oid) = repo.head().ok().and_then(|h| h.target()) else {
        return false;
    };
    let Some(remote_oid) = repo
        .find_reference(&format!("refs/remotes/origin/{branch}"))
        .ok()
        .and_then(|r| r.target())
    else {
        return false;
    };
    repo.graph_ahead_behind(local_oid, remote_oid)
        .map(|(ahead, _)| ahead > 0)
        .unwrap_or(false)
}

#[cfg(feature = "git-sync")]
pub(crate) fn run_pull_only_with_pending(
    vault_path: &Path,
    device_id: &str,
    devkey_seal: Option<&[u8; 32]>,
    enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    discard_stale: bool,
) -> Result<(PullReport, PullFacts), String> {
    use baluard_core::sync::engine::{
        PullResult, SyncEngine, is_access_denied_error, is_network_error,
    };

    let mut engine = SyncEngine::new(vault_path, device_id, devkey_seal);
    if let Some(vk) = enroll_vk {
        engine = engine.with_enroll_verify_key(vk);
    }
    let repo = match engine.open_repo() {
        Ok(r) => r,
        // Access-denied FIRST: a provider strike surfaces as an HTTP
        // status inside a Network-class error, so the network arm would
        // shadow it if it came first (review F1).
        Err(ref e) if is_access_denied_error(e) => {
            return Ok((PullReport::AccessDenied, PullFacts::default()));
        }
        Err(ref e) if is_network_error(e) => {
            return Ok((PullReport::Offline, PullFacts::default()));
        }
        Err(e) => return Err(format_sync_err(&e)),
    };
    if discard_stale {
        engine
            .discard_stale_merge_state(&repo)
            .map_err(|e| format!("{e}"))?;
    }
    match engine.pull(&repo, "origin") {
        // A background pull that hits a conflict: keep local via the same
        // keep-local path the full cycle uses. No push here (the next
        // mutation-triggered cycle, or manual sync, will push the merge).
        Ok(PullResult::Conflict {
            files,
            local_oid,
            remote_oid,
        }) => Ok((
            PullReport::Paused,
            PullFacts {
                pending_conflicts: vec![baluard_core::sync::engine::PendingConflictState {
                    files,
                    local_oid,
                    remote_oid,
                }],
                ..Default::default()
            },
        )),
        // P5b: the pull wrote cipher files through the engine, bypassing
        // VaultHandle's index-rebuild hooks. Invalidate the local-only index
        // (keyless) so the next list rebuilds from disk — but ONLY when
        // content actually changed: an AlreadyUpToDate idle pull must not
        // force a full O(N) re-decrypt at the next list.
        Ok(PullResult::FastForward) | Ok(PullResult::Merged) => {
            SyncEngine::invalidate_local_index(vault_path);
            let needs_push = repo_needs_push(vault_path, device_id);
            let dirty = sweepable_dirty(&engine, &repo);
            Ok((
                PullReport::Pulled,
                PullFacts {
                    needs_push,
                    dirty,
                    ..Default::default()
                },
            ))
        }
        Ok(PullResult::AlreadyUpToDate) => {
            let needs_push = repo_needs_push(vault_path, device_id);
            let dirty = sweepable_dirty(&engine, &repo);
            Ok((
                PullReport::UpToDate,
                PullFacts {
                    needs_push,
                    dirty,
                    ..Default::default()
                },
            ))
        }
        // Access-denied before network: same shadowing rule as above.
        Err(ref e) if is_access_denied_error(e) => {
            Ok((PullReport::AccessDenied, PullFacts::default()))
        }
        Err(ref e) if is_network_error(e) => Ok((PullReport::Offline, PullFacts::default())),
        // A dirty-worktree refusal is transient: transitioning to Dirty lets
        // the coordinator sweep and push on the next sync cycle.
        Err(ref e)
            if matches!(
                e,
                baluard_core::error::BaluardError::Sync(
                    baluard_core::error::SyncError::DirtyWorktree
                )
            ) =>
        {
            Ok((
                PullReport::Skipped,
                PullFacts {
                    needs_push: true,
                    dirty: true,
                    ..Default::default()
                },
            ))
        }
        // Another engine holds meta/sync.lock (join-poll, background
        // fetch, a manual sync): no state change, the tick retries.
        Err(ref e)
            if matches!(
                e,
                baluard_core::error::BaluardError::Sync(baluard_core::error::SyncError::Busy)
            ) =>
        {
            Ok((PullReport::Busy, PullFacts::default()))
        }
        Err(e) => Err(format_sync_err(&e)),
    }
}

#[cfg(not(feature = "git-sync"))]
pub(crate) fn run_pull_only_with_pending(
    _vault_path: &Path,
    _device_name: &str,
    _devkey_seal: Option<&[u8; 32]>,
    _enroll_vk: Option<baluard_core::sync::engine::EnrollVerifyKey>,
    _discard_stale: bool,
) -> Result<(PullReport, PullFacts), String> {
    Ok((PullReport::Pulled, PullFacts::default()))
}

/// Does the repo carry sweepable dirty paths? Cheap: the engine already
/// opened the repo; a missing/closed repo reads as not dirty.
#[cfg(feature = "git-sync")]
fn sweepable_dirty(
    engine: &baluard_core::sync::engine::SyncEngine,
    repo: &git2::Repository,
) -> bool {
    engine
        .sweepable_dirty_paths(repo)
        .map(|p| !p.is_empty())
        .unwrap_or(false)
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_entry(slug: &str) -> baluard_core::vault::registry::VaultEntry {
        baluard_core::vault::registry::VaultEntry {
            slug: slug.to_string(),
            display_name: slug.to_string(),
            path: std::path::PathBuf::from("/tmp"),
            provider: None,
            remote_url: None,
            last_synced: None,
            last_opened: None,
            vault_id: uuid::Uuid::new_v4(),
            merge_opt_in: None,
            merge_ceiling_seen: false,
        }
    }

    // Phase 2b holistic review fix #1 regression: deactivate() must clear
    // pending_conflicts so state and the queue never disagree. Pre-fix, a
    // lock_all on window-blur mid-conflict reset state to Idle but left the
    // queue populated, permanently hiding the still-unresolved conflict from
    // the UI and wedging the next CRUD's commit on the unmerged index.
    //
    // We can't easily populate pending_conflicts without a real two-device
    // sync cycle (no public setter), so this asserts the invariant at the
    // boundary we control: a fresh handle has count 0, and deactivate (even
    // called repeatedly / without activate) keeps it at 0 + state Idle. The
    // full pause->deactivate->activate->re-detect round-trip is covered by
    // the deferred two-device crypto integration test.
    #[tokio::test]
    async fn deactivate_clears_state_and_keeps_queue_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());

        // Fresh: clean.
        assert_eq!(h.pending_conflict_count().await, 0);
        assert_eq!(h.status().await.state, AutoSyncState::Idle);

        // activate is a no-op without a real remote, but should not populate
        // pending_conflicts either.
        h.activate("test-device".to_string(), None, None).await;
        assert_eq!(h.pending_conflict_count().await, 0);

        // deactivate must reset to Idle + drain any pending conflicts.
        h.deactivate().await;
        assert_eq!(h.status().await.state, AutoSyncState::Idle);
        assert_eq!(
            h.pending_conflict_count().await,
            0,
            "deactivate must clear pending_conflicts (state/queue desync regression)"
        );
    }

    // ── Event-method surface tests (Phase 0 Task #2) ─────────────────────
    //
    // These verify the CONTRACT of the mobile event surface without a real
    // git remote: that each event method resolves to the correct underlying
    // state transition, that guards (no-op unless active, no-op unless Offline)
    // hold, and that `on_background` flushes a Dirty debounce immediately.
    //
    // The full Offline-recovery reproduction (offline_tick driving Offline→Idle
    // on a real network recovery) needs a two-device git fixture and is covered
    // by the same deferred crypto integration test as the pause/resume cycle
    // above. What we CAN prove here: offline_tick is a no-op unless Offline,
    // so a host can safely call it on every foreground tick without spamming
    // pulls when the vault is healthy.

    #[tokio::test]
    async fn event_methods_noop_when_inactive() {
        // Before activate, every event method must be a safe no-op (mobile may
        // fire lifecycle hooks before the coordinator is wired).
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());

        h.on_unlock("d".to_string()).await;
        h.on_mutation("d".to_string()).await;
        h.on_foreground("d".to_string()).await;
        h.on_background().await;
        h.pull_now("d".to_string()).await;
        h.offline_tick("d".to_string()).await;
        assert!(h.on_conflict().await.is_none());

        let s = h.status().await;
        assert!(!s.active);
        assert_eq!(s.state, AutoSyncState::Idle);
        assert_eq!(s.pending, 0, "inactive nudge must not accumulate pending");
    }

    #[tokio::test]
    async fn on_mutation_arms_debounce_and_sets_dirty() {
        // The core event: a CRUD mutation arms the 5s debounce and marks Dirty.
        // We activate WITHOUT a real remote (activate sets active=true + Idle,
        // but no provider is connected); on_mutation still arms the debounce
        // because it only checks `active`, not remote reachability.
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;

        h.on_mutation("test-device".to_string()).await;
        let s = h.status().await;
        assert_eq!(s.state, AutoSyncState::Dirty, "on_mutation must set Dirty");
        assert_eq!(s.pending, 1, "on_mutation must increment pending");

        // A burst coalesces: second nudge within the debounce window.
        h.on_mutation("test-device".to_string()).await;
        let s = h.status().await;
        assert_eq!(s.pending, 2, "burst must accumulate in pending");
        assert_eq!(s.state, AutoSyncState::Dirty);

        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_sync_after_change_blocks_arming_until_enabled() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(false, false, false).await;

        h.on_mutation("test-device".to_string()).await;
        let s = h.status().await;
        assert_eq!(s.state, AutoSyncState::Idle, "blocked nudge must not arm");
        assert_eq!(s.pending, 0, "blocked nudge must not count pending");

        h.set_nudge_policy(true, false, false).await;
        h.on_mutation("test-device".to_string()).await;
        let s = h.status().await;
        assert_eq!(s.state, AutoSyncState::Dirty, "enabled nudge must arm");
        assert_eq!(s.pending, 1);
        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_rearms_pending_dirty_edit_when_unblocked() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(false, true, true).await;
        {
            let mut inner = h.inner.lock().await;
            inner.state = AutoSyncState::Dirty;
            inner.pending = 1;
        }

        h.set_nudge_policy(true, true, false).await;
        let inner = h.inner.lock().await;
        assert_eq!(inner.state, AutoSyncState::Dirty);
        assert_eq!(inner.pending, 1);
        assert!(
            inner.debounce.as_ref().is_some_and(|h| !h.is_finished()),
            "unblocking the policy must re-arm a pending dirty edit"
        );
        drop(inner);

        h.set_nudge_policy(false, true, true).await;
        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_rearm_skips_conflict_pause() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(false, true, true).await;
        {
            let mut inner = h.inner.lock().await;
            inner.state = AutoSyncState::NeedsDecision;
            inner.pending = 1;
        }

        h.set_nudge_policy(true, true, false).await;
        let inner = h.inner.lock().await;
        assert_eq!(inner.state, AutoSyncState::NeedsDecision);
        assert!(inner.debounce.is_none(), "conflict pause must not arm");
        drop(inner);
        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_blocks_dirty_worktree_promotion() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.set_nudge_policy(false, false, false).await;
        {
            let mut inner = h.inner.lock().await;
            let facts = PullFacts {
                dirty: true,
                ..Default::default()
            };
            apply_pull_outcome(&mut inner, PullReport::UpToDate, facts, &h.paused_flag);
            assert_eq!(inner.state, AutoSyncState::Idle);
            apply_pull_outcome(
                &mut inner,
                PullReport::Skipped,
                PullFacts::default(),
                &h.paused_flag,
            );
            assert_eq!(inner.state, AutoSyncState::Idle);
        }
        h.set_nudge_policy(true, false, false).await;
        {
            let mut inner = h.inner.lock().await;
            let facts = PullFacts {
                dirty: true,
                ..Default::default()
            };
            apply_pull_outcome(&mut inner, PullReport::UpToDate, facts, &h.paused_flag);
            assert_eq!(inner.state, AutoSyncState::Dirty);
        }
    }

    #[tokio::test]
    async fn nudge_policy_still_queues_pending_during_conflict() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(false, true, true).await;
        h.inner.lock().await.state = AutoSyncState::NeedsDecision;
        h.on_mutation("test-device".to_string()).await;
        let inner = h.inner.lock().await;
        assert_eq!(inner.state, AutoSyncState::NeedsDecision);
        assert_eq!(inner.pending, 1);
        assert!(inner.debounce.is_none());
        drop(inner);
        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_wifi_only_blocks_only_on_metered_network() {
        let tmp = tempfile::tempdir().unwrap();
        let metered = AutoSyncHandle::new(tmp.path());
        metered
            .activate("test-device".to_string(), None, None)
            .await;
        metered.set_nudge_policy(true, true, true).await;
        metered.on_mutation("test-device".to_string()).await;
        assert_eq!(metered.status().await.state, AutoSyncState::Idle);
        assert_eq!(metered.status().await.pending, 0);
        metered.deactivate().await;

        let unmetered = AutoSyncHandle::new(tmp.path());
        unmetered
            .activate("test-device".to_string(), None, None)
            .await;
        unmetered.set_nudge_policy(true, true, false).await;
        unmetered.on_mutation("test-device".to_string()).await;
        assert_eq!(unmetered.status().await.state, AutoSyncState::Dirty);
        assert_eq!(unmetered.status().await.pending, 1);
        unmetered.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_leaves_manual_and_sync_after_change_background_paths_ungated() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(false, true, true).await;

        let (report, _) = h.sync_now_detailed("test-device".to_string()).await;
        assert_ne!(report, PullReport::Idle, "manual sync_now must still run");

        let pull = h.pull_now("test-device".to_string()).await;
        assert_ne!(pull, PullReport::Idle, "lifecycle pull must still run");

        h.set_nudge_policy(true, false, false).await;
        h.on_mutation("test-device".to_string()).await;
        assert_eq!(h.status().await.state, AutoSyncState::Dirty);
        h.set_nudge_policy(false, false, false).await;
        h.on_background().await;
        assert!(
            h.last_error().await.is_some(),
            "sync_after_change=false must not gate the background flush"
        );
        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_policy_wifi_only_gates_background_flush_on_metered() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.set_nudge_policy(true, true, false).await;
        h.on_mutation("test-device".to_string()).await;
        assert_eq!(h.status().await.state, AutoSyncState::Dirty);
        assert_eq!(h.status().await.pending, 1);

        h.set_nudge_policy(true, true, true).await;
        h.on_background().await;
        let s = h.status().await;
        assert_eq!(
            s.state,
            AutoSyncState::Dirty,
            "blocked flush must keep Dirty"
        );
        assert_eq!(s.pending, 1, "blocked flush must keep pending work");
        assert!(
            h.last_error().await.is_none(),
            "blocked background flush must not run fire_sync"
        );

        h.set_nudge_policy(true, true, false).await;
        let inner = h.inner.lock().await;
        assert!(
            inner.debounce.as_ref().is_some_and(|h| !h.is_finished()),
            "unblocking Wi-Fi-only must re-arm the pending edit"
        );
        drop(inner);
        h.deactivate().await;
    }

    #[tokio::test]
    async fn on_background_flushes_dirty_debounce_immediately() {
        // THE critical mobile contract (plan §3.5 "Flush-on-background is
        // mandatory"): on_background must fire a Dirty debounce NOW, not wait
        // for the 5s timer the OS is about to suspend. We verify the state
        // transition Dirty → Syncing (the flush armed fire_sync).
        //
        // fire_sync will fail (no real remote) and settle back to Idle; we
        // can't assert Syncing deterministically across awaits, so we verify
        // the NEGATIVE: after on_background, the debounce handle is gone
        // (flushed) and pending has reset to 0 (fire_sync clears it). A plain
        // 5s-wait path would still show pending > 0 and Dirty here.
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.on_mutation("test-device".to_string()).await;
        assert_eq!(h.status().await.state, AutoSyncState::Dirty);

        h.on_background().await;

        // fire_sync ran (and failed on no remote): the queued edit is kept
        // pending for a Dirty retry and last_error records the failure. The
        // 5s-wait path would leave the debounce armed and last_error unset.
        let s = h.status().await;
        assert!(
            h.last_error().await.is_some(),
            "on_background must flush the Dirty debounce now (the cycle must have run and failed), not wait the 5s timer"
        );
        assert_eq!(
            s.pending, 1,
            "the failed cycle must keep the queued edit pending for retry"
        );
        assert_eq!(s.state, AutoSyncState::Dirty);

        h.deactivate().await;
    }

    #[tokio::test]
    async fn on_background_noop_when_not_dirty() {
        // No pending debounce → on_background is a cheap no-op. Prevents
        // mobile from firing empty push cycles every time the app backgrounds.
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        assert_eq!(h.status().await.state, AutoSyncState::Idle);

        h.on_background().await; // must not panic, must not change state
        assert_eq!(h.status().await.state, AutoSyncState::Idle);

        h.deactivate().await;
    }

    #[tokio::test]
    async fn offline_tick_noop_when_not_offline() {
        // offline_tick is the host-scheduled 30s probe mobile MUST fire while
        // foregrounded. It must be a no-op when the vault is healthy (Idle),
        // otherwise every 30s tick would spam a redundant pull. Only fires
        // when state == Offline. (The Offline→Idle recovery transition itself
        // requires a real two-device git fixture; here we prove the guard.)
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        assert_eq!(h.status().await.state, AutoSyncState::Idle);

        // Idle: no-op. We can't observe "did not pull" directly without a
        // remote, but we assert the guard short-circuits without touching
        // state (no transition away from Idle).
        h.offline_tick("test-device".to_string()).await;
        assert_eq!(
            h.status().await.state,
            AutoSyncState::Idle,
            "offline_tick must be a no-op when not Offline"
        );

        h.deactivate().await;
    }

    #[tokio::test]
    async fn pull_only_skips_when_needs_decision() {
        // Regression for peer-review finding #7 (2026-07-23):
        // pull_only must NOT run a git pull while a conflict is paused for
        // field-level resolution — the index/worktree are mid-merge and a pull
        // would race the resolution (corruption risk). nudge and background_loop
        // already guard this; pull_only (now reachable from 3 new Task #2 event
        // entry points: pull_now, offline_tick, on_unlock) must too.
        //
        // We can't reach NeedsDecision via a real sync cycle in a unit test
        // (no two-device git fixture), so force_state_for_test sets it directly.
        // The guard short-circuits before touching cycle_lock or the repo, so
        // state stays NeedsDecision (proving pull_only returned early rather
        // than running and settling to Idle/Offline).
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.force_state_for_test(AutoSyncState::NeedsDecision).await;
        assert_eq!(h.status().await.state, AutoSyncState::NeedsDecision);

        // Every public event that delegates to pull_only must be gated, and
        // the user-facing one must report the pause instead of a pull.
        let report = h.pull_now("test-device".to_string()).await;
        assert_eq!(report, PullReport::Paused, "pull_now must report the pause");
        h.offline_tick("test-device".to_string()).await;
        h.on_unlock("test-device".to_string()).await;
        h.on_foreground("test-device".to_string()).await; // -> nudge_focus_pull -> pull_only

        // State unchanged: the guard fired on every path.
        assert_eq!(
            h.status().await.state,
            AutoSyncState::NeedsDecision,
            "pull_only (and its event wrappers) must skip in NeedsDecision, \
             not race the paused conflict resolution"
        );

        h.deactivate().await;
    }

    #[tokio::test]
    async fn nudge_focus_pull_throttles_after_unsuccessful_attempt() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        assert!(h.focus_pull_due().await);

        h.nudge_focus_pull("test-device".to_string()).await;
        assert!(
            h.last_sync_secs().await.is_none(),
            "tempdir has no remote, so last_sync stays None"
        );
        assert!(
            !h.focus_pull_due().await,
            "cooldown must block repeat focus pulls even when the attempt did not sync"
        );

        h.deactivate().await;
        assert!(h.inner.lock().await.last_focus_pull_attempt.is_none());
    }

    #[test]
    fn stamp_registry_entry_sets_last_synced_on_the_known_slug() {
        let mut reg = baluard_core::vault::registry::VaultRegistry::default();
        reg.add(test_entry("baluard-a")).unwrap();
        assert!(stamp_registry_entry(&mut reg, "baluard-a"));
        assert!(reg.get("baluard-a").unwrap().last_synced.is_some());
    }

    #[test]
    fn stamp_registry_entry_refuses_unknown_slugs() {
        let mut reg = baluard_core::vault::registry::VaultRegistry::default();
        assert!(!stamp_registry_entry(&mut reg, "baluard-missing"));
    }

    #[test]
    fn stamp_due_enforces_the_persist_throttle() {
        assert!(stamp_due(None, 1_000));
        assert!(!stamp_due(Some(0), 59_999));
        assert!(stamp_due(Some(0), 60_000));
        assert!(!stamp_due(Some(30_000), 89_999));
        assert!(stamp_due(Some(30_000), 90_000));
    }

    #[tokio::test]
    async fn record_success_advances_the_in_memory_clock_without_a_registry() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        assert_eq!(h.last_sync_secs().await, None);
        // No .baluard marker in the tempdir: the registry persist no-ops.
        h.record_success().await;
        assert!(h.last_sync_secs().await.is_some());
    }

    #[cfg(feature = "git-sync")]
    fn make_sync_pair() -> (
        tempfile::TempDir,
        tempfile::TempDir,
        tempfile::TempDir,
        String,
        baluard_core::sync::engine::SyncEngine,
        git2::Repository,
        baluard_core::sync::engine::SyncEngine,
        git2::Repository,
    ) {
        use baluard_core::sync::engine::SyncEngine;

        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("vault.git");
        let bare = git2::Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let remote_url = format!("file://{}", remote_path.display());

        let origin_dir = tempfile::tempdir().unwrap();
        let id_a = uuid::Uuid::new_v4().to_string();
        let engine_a = SyncEngine::new(origin_dir.path(), &id_a, None);
        let repo_a = engine_a.init_repo().unwrap();
        std::fs::write(origin_dir.path().join("a.enc"), b"v1").unwrap();
        engine_a.commit_all(&repo_a, "init").unwrap();
        repo_a.remote("origin", &remote_url).unwrap();
        engine_a.push(&repo_a, "origin").unwrap();
        let branch = SyncEngine::resolve_default_branch(&repo_a);
        bare.reference_symbolic(
            "HEAD",
            &format!("refs/heads/{branch}"),
            true,
            "set default branch",
        )
        .unwrap();

        let clone_dir = tempfile::tempdir().unwrap();
        let id_b = uuid::Uuid::new_v4().to_string();
        let cloned = git2::Repository::clone(&remote_url, clone_dir.path()).unwrap();
        std::fs::create_dir_all(clone_dir.path().join("meta")).unwrap();
        std::fs::write(clone_dir.path().join("meta/device-id"), &id_b).unwrap();
        let engine_b = SyncEngine::new(clone_dir.path(), &id_b, None);

        (
            remote_dir, origin_dir, clone_dir, id_b, engine_a, repo_a, engine_b, cloned,
        )
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn pull_now_transitions_to_dirty_when_local_is_ahead() {
        let (_remote_dir, _origin_dir, _clone_dir, id_b, _engine_a, _repo_a, engine_b, cloned) =
            make_sync_pair();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        // Simulate commit_enrollment_bundle: local commit ahead 1 of origin.
        std::fs::write(clone_path.join("b.enc"), b"local").unwrap();
        engine_b.commit_all(&cloned, "local commit").unwrap();

        let h = AutoSyncHandle::new(&clone_path);
        h.activate(id_b.clone(), None, None).await;
        let report = h.pull_now(id_b).await;
        assert_eq!(report, PullReport::UpToDate);
        assert_eq!(
            h.status().await.state,
            AutoSyncState::Dirty,
            "ahead>0 after pull_now must mark Dirty so background_loop pushes"
        );
        h.deactivate().await;
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn pull_now_transitions_to_dirty_when_skipped_for_dirty_worktree() {
        let (_remote_dir, origin_dir, _clone_dir, id_b, engine_a, repo_a, _engine_b, cloned) =
            make_sync_pair();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        std::fs::write(origin_dir.path().join("a.enc"), b"v2-remote").unwrap();
        engine_a.commit_all(&repo_a, "remote update").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        std::fs::write(clone_path.join("a.enc"), b"v2-local").unwrap();

        let h = AutoSyncHandle::new(&clone_path);
        h.activate(id_b.clone(), None, None).await;
        let report = h.pull_now(id_b).await;
        assert_eq!(report, PullReport::Skipped);
        assert_eq!(
            h.status().await.state,
            AutoSyncState::Dirty,
            "Skipped (DirtyWorktree) must mark Dirty so background_loop heals via sync cycle"
        );
        h.deactivate().await;
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn pull_now_arms_a_sweep_for_out_of_band_dirty_paths() {
        let (_remote_dir, _origin_dir, _clone_dir, id_b, _engine_a, _repo_a, _engine_b, cloned) =
            make_sync_pair();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        // An internal writer rewrote a tracked-meta path without nudging
        // (migration/device-name class): the mutation queue is empty and
        // the remote is quiet. This was the frozen-dot wedge: the pull
        // went UpToDate and the FSM settled to Idle forever.
        std::fs::create_dir_all(clone_path.join("meta")).unwrap();
        std::fs::write(clone_path.join("meta/settings.enc"), b"rewritten").unwrap();

        let h = AutoSyncHandle::new(&clone_path);
        h.activate(id_b.clone(), None, None).await;
        let report = h.pull_now(id_b).await;
        assert_eq!(report, PullReport::UpToDate);
        assert_eq!(
            h.status().await.state,
            AutoSyncState::Dirty,
            "sweepable dirty paths with an empty queue must arm the sweeping cycle"
        );
        h.deactivate().await;
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn a_sweep_that_admits_nothing_commits_nothing() {
        let (_remote_dir, _origin_dir, _clone_dir, _id_b, _engine_a, _repo_a, engine_b, cloned) =
            make_sync_pair();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        // Simulate a remote-supplied .gitignore that dropped the device-
        // local ignore lines: the secret file shows up untracked but must
        // stay out of the sweepable set (staging it would push the
        // device's private key to the remote).
        std::fs::remove_file(clone_path.join(".gitignore")).unwrap();
        std::fs::write(clone_path.join("meta/device-privkey.json"), b"{}").unwrap();
        let sweepable = engine_b.sweepable_dirty_paths(&cloned).unwrap();
        assert!(
            !sweepable.iter().any(|p| p.contains("device-privkey")),
            "device-local secret files must never enter the sweepable set"
        );

        // A path admission always refuses (deny-by-default meta catch-all):
        // the sweep must restore it, not sign an empty commit the device
        // can never push away.
        std::fs::create_dir_all(clone_path.join("unknown")).unwrap();
        std::fs::write(clone_path.join("unknown/x.enc"), b"stray").unwrap();

        let before = cloned.head().unwrap().peel_to_commit().unwrap().id();
        engine_b.commit_all(&cloned, "vault update").unwrap();
        let after = cloned.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(
            before, after,
            "an empty admitted set must not create an empty commit"
        );
        let rest = engine_b.sweepable_dirty_paths(&cloned).unwrap();
        assert!(
            rest.is_empty(),
            "the sweep must converge every sweepable path (left: {rest:?})"
        );
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn sync_now_reports_paused_and_touches_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let h = AutoSyncHandle::new(tmp.path());
        h.activate("test-device".to_string(), None, None).await;
        h.force_state_for_test(AutoSyncState::NeedsDecision).await;

        let (report, _) = h.sync_now_detailed("test-device".to_string()).await;
        assert_eq!(
            report,
            PullReport::Paused,
            "the manual full cycle must honor the pause"
        );
        assert_eq!(
            h.status().await.state,
            AutoSyncState::NeedsDecision,
            "sync_now must not clobber the paused state or race the resolution"
        );

        h.deactivate().await;
    }

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn a_failed_cycle_does_not_strand_syncing() {
        let (_remote_dir, _origin_dir, _clone_dir, id_b, _engine_a, _repo_a, _engine_b, cloned) =
            make_sync_pair();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        // Break the remote: the cycle's pull leg fails with a non-network
        // git error. The error arms must reset the FSM and keep the queued
        // edit pending as a Dirty retry — leaving Syncing killed the
        // background pull cadence forever, and going Idle would strand
        // the edit until the next mutation.
        cloned
            .remote_set_url("origin", "file:///nonexistent-baluard-remote")
            .unwrap();
        std::fs::write(clone_path.join("b.enc"), b"local").unwrap();

        let h = AutoSyncHandle::new(&clone_path);
        h.activate(id_b.clone(), None, None).await;
        h.on_mutation(id_b.clone()).await;
        h.on_background().await;

        let s = h.status().await;
        assert_eq!(
            s.pending, 1,
            "a failed cycle must keep the queued edit pending for retry"
        );
        assert_eq!(
            s.state,
            AutoSyncState::Dirty,
            "a failed cycle must reset the FSM to a Dirty retry, not strand Syncing"
        );

        h.deactivate().await;
    }

    #[cfg(feature = "git-sync")]
    #[test]
    fn background_pull_pauses_on_conflict_instead_of_keeping_local() {
        let (_remote_dir, origin_dir, _clone_dir, id_b, engine_a, repo_a, engine_b, cloned) =
            make_sync_pair();
        let origin_path = origin_dir.path().to_path_buf();
        let clone_path = cloned.workdir().unwrap().to_path_buf();

        // Both devices edit the same cipher file with divergent contents.
        std::fs::create_dir_all(origin_path.join("ciphers")).unwrap();
        std::fs::write(origin_path.join("ciphers/shared.enc"), b"remote-v1").unwrap();
        engine_a.commit_all(&repo_a, "remote edit").unwrap();
        engine_a.push(&repo_a, "origin").unwrap();

        std::fs::create_dir_all(clone_path.join("ciphers")).unwrap();
        std::fs::write(clone_path.join("ciphers/shared.enc"), b"local-v1").unwrap();
        engine_b.commit_all(&cloned, "local edit").unwrap();

        let (report, facts) =
            run_pull_only_with_pending(&clone_path, &id_b, None, None, true).expect("pull result");
        assert_eq!(
            report,
            PullReport::Paused,
            "background pull must pause on conflict instead of silently keeping local"
        );
        assert!(
            !facts.pending_conflicts.is_empty(),
            "paused pull must carry PendingConflictState for the UI"
        );

        let handle = AutoSyncHandle::new(&clone_path);
        let paused = handle.paused_flag();
        let mut inner = handle.inner.blocking_lock();
        let (fresh, _) = apply_pull_outcome(&mut inner, report, facts, &paused);
        assert!(!fresh, "paused pull must not advance last_sync");
        assert_eq!(inner.state, AutoSyncState::NeedsDecision);
        assert_eq!(inner.pending_conflicts.len(), 1);
    }
}
