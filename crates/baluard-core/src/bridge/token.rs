//! Bridge token + the allowlist it enforces.
//!
//! A `BridgeToken` is a distinct, scoped credential — NOT the per-vault session
//! token. It lives in the daemon's host-level registry
//! (`HashMap<PairingId, BridgeTokenEntry>`), is re-minted per NMH spawn via
//! `bridge.reauth`, expires on the same TTL as the vault token, and permits
//! only [`BRIDGE_ALLOWED_ACTIONS`].
//!
//! The allowlist is the security property. It is enforced server-side in the
//! daemon (and defense-in-depth in the NMH). See Decision 7 + Decision 5.

use zeroize::Zeroize;
use zeroize::Zeroizing;

/// 4 hours. Mirrors `SESSION_TOKEN_TTL_SECONDS` in the daemon's `state.rs`.
/// Kept here as a single source of truth the daemon imports.
pub const BRIDGE_TOKEN_TTL_SECONDS: u64 = 4 * 3600;

/// Error the daemon returns when a `bridge.*` action arrives carrying a
/// bridge-shaped (64-hex) token that isn't in the live registry — i.e. the
/// token is stale (daemon restarted, pairing revoked, or token expired).
///
/// The live token map is in-memory only, so it's empty after a daemon
/// restart even though the on-disk pairing secret is still valid. Without
/// this sentinel the request would fall through to the normal router and
/// surface a confusing `"Unknown action: bridge.match"` to the user.
///
/// The NMH matches this string to drop its cached token, re-run
/// `bridge.reauth` (which re-mints from the still-valid pairing file), and
/// retry the action once — transparent recovery. Kept here so the daemon
/// (emitter) and the NMH (matcher) cannot drift apart.
///
/// Scoped to `bridge.*` actions only: those are exclusively issued by the
/// extension, so a 64-hex miss there is unambiguously a stale bridge token
/// (never a desktop/CLI session token, which is also 64-hex but is used for
/// `vault.*`, not `bridge.*`).
pub const STALE_TOKEN_ERROR: &str = "stale bridge token";

/// The allowlist of actions a bridge token may perform (Decision 7).
///
/// Deliberately does NOT include `vault.list_full` (bulk plaintext), nor
/// destructive ops (`vault.delete`, `device.revoke`, `vault.export`, ...),
/// nor `favicon.get`/`settings.get`/`generator.history_list`.
///
/// `vault.update` is allowed but FIELD-GATED in the daemon handler: bridge
/// tokens may NOT modify `fido2_credentials` or `uris` (Decision 7 / 13).
pub const BRIDGE_ALLOWED_ACTIONS: &[&str] = &[
    "bridge.match",          // URL -> matching CipherMeta (metadata only, no passwords)
    "bridge.search",         // popup search: metadata rows (no passwords), server-capped at 20
    "vault.get",             // single selected credential, on fill/copy only
    "vault.add",             // capture new login
    "vault.update",          // capture password change (field-gated for bridge tokens)
    "cipher.totp_code",      // TOTP copy (derived code only; seed never crosses)
    "generator.history_add", // record a freshly-generated password
    "generator.history_clear",
    "bridge.config",         // returns ONLY default_uri_match
    "bridge.request_unlock", // ask the desktop to unlock a merge-eligible vault (§4.7 v2)
    "sync.autosync_status",  // read-only sync badge
    // Browser WebAuthn ceremonies (ADR 0095 browser extension). The
    // provider routes keep all key material and counters Rust-side; the
    // desktop two-phase routes stay off this list on purpose.
    "passkey.list",              // passkey metadata rows for one rp_id
    "passkey.provider_register", // sign a registration from the RP's own options
    "passkey.provider_assert",   // sign an assertion for ONE pinned credential
    "passkey.store_registered",  // file the pending credential into a Login
    "passkey.consume_assertion", // persist the pinned ceremony's counter
    "passkey.verify", // re-auth: rate-limited master-password proof stamping the UV window
];

/// Membership test against the allowlist. Used by both the daemon (authoritative)
/// and the NMH (defense-in-depth).
pub fn is_allowed(action: &str) -> bool {
    BRIDGE_ALLOWED_ACTIONS.contains(&action)
}

/// A 256-bit bridge token. Zeroized on drop. Hex on the wire + in the registry.
#[derive(Clone, PartialEq, Eq)]
pub struct BridgeToken(Box<[u8; 32]>);

impl BridgeToken {
    pub fn generate() -> Self {
        let mut buf = Box::new([0u8; 32]);
        getrandom::fill(buf.as_mut_slice()).expect("os entropy");
        Self(buf)
    }

    pub fn to_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.0))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for BridgeToken {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for BridgeToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BridgeToken(**redacted**)")
    }
}

/// A live entry in the daemon's host-level bridge-token registry.
///
/// One per `PairingId`. Multiple NMH processes for the same pairing reuse the
/// same live token (`bridge.reauth` is idempotent). The token is invalidated
/// when: (a) the active vault locks (every bridge request re-checks unlocked
/// state), (b) it expires (`created + BRIDGE_TOKEN_TTL_SECONDS`), or
/// (c) `bridge.revoke` drops the entry.
#[derive(Debug, Clone)]
pub struct BridgeTokenEntry {
    /// The token bytes the NMH stamps on forwarded requests. Hex-compared
    /// against the request's `session_token` field.
    pub token: BridgeToken,
    /// Unix epoch seconds when minted.
    pub created: u64,
    /// Per-pairing abuse limiter state (loose window over `bridge.match` +
    /// `vault.get`). See Decision 5.
    pub reads_in_window: u32,
    pub window_started_at: u64,
    /// Per-pairing burst throttle for `bridge.match` (non-revoking).
    pub matches_in_window: u32,
    pub match_window_started_at: u64,
    /// Cipher ids this pairing's surfaced rows (search AND match) named,
    /// mapped to their vault slug. Popup-picked reads without a page URL
    /// are allowed only for an id in this set, so a blind UUID guess from
    /// a compromised extension still fails. [hit_order] keeps insertion
    /// order so the oldest entries evict first at the cap.
    pub search_hits: std::collections::HashMap<String, String>,
    pub hit_order: std::collections::VecDeque<String>,
    /// Timestamps of the pairing's secret reads over the trailing 24 h
    /// (rolling day cap; the per-minute window only bounds bursts).
    pub read_stamps: std::collections::VecDeque<u64>,
}

/// Upper bound on remembered search hits per pairing. One search window
/// replaces the whole set, so this caps worst-case memory, not abuse.
pub const BRIDGE_SEARCH_HIT_MEMORY: usize = 200;

impl BridgeTokenEntry {
    pub fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    /// Fresh entry with a new token, clock-stamped now.
    pub fn fresh() -> Self {
        let now = Self::now();
        Self {
            token: BridgeToken::generate(),
            created: now,
            reads_in_window: 0,
            window_started_at: now,
            matches_in_window: 0,
            match_window_started_at: now,
            search_hits: std::collections::HashMap::new(),
            hit_order: std::collections::VecDeque::new(),
            read_stamps: std::collections::VecDeque::new(),
        }
    }

    /// Has the token exceeded its TTL?
    pub fn is_expired(&self) -> bool {
        let now = Self::now();
        now.saturating_sub(self.created) > BRIDGE_TOKEN_TTL_SECONDS
    }
}

/// Reads-per-minute cap before a pairing is auto-revoked.
/// A human fills a handful of logins a minute; ~30/min is generous. Burst abuse
/// (a compromised browser looping `bridge.match` over a domain list then
/// `vault.get`-ing every hit) trips this and revokes the pairing.
pub const READ_RATE_LIMIT_PER_MINUTE: u32 = 30;

/// Match-per-minute burst throttle for `bridge.match` (non-revoking).
pub const MATCH_RATE_LIMIT_PER_MINUTE: u32 = 120;

/// The rolling-day window length (seconds).
pub const READ_RATE_WINDOW_DAY_SECONDS: u64 = 86_400;

/// Secret reads per rolling 24 h before the pairing is auto-revoked.
/// Mirrors the tether channel's named daily ceiling: without it a patient
/// compromised extension drains a vault at 30 reads a minute, window
/// after window. A fill costs up to two reads (vault.get plus the TOTP
/// code), so this allows about 100 fills a day; the stamps live in the
/// daemon's memory and a restart resets the window like the per-minute
/// cap does.
pub const READ_RATE_LIMIT_PER_DAY: u32 = 200;

/// The sliding window length (seconds) for the read cap.
pub const READ_RATE_WINDOW_SECONDS: u64 = 60;

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn allowlist_excludes_bulk_and_destructive() {
        for forbidden in [
            "vault.list_full",
            "vault.delete",
            "vault.export",
            "device.revoke",
            "vault.change_password",
            "settings.get",
            "settings.set",
            "favicon.get",
            "generator.history_list",
            "passkey.delete",
            "ssh.generate_key",
            "provider.disconnect",
            "sync.pull",
        ] {
            assert!(
                !is_allowed(forbidden),
                "{forbidden} must NOT be bridge-allowed"
            );
        }
    }

    #[test]
    fn allowlist_includes_capture_and_read() {
        for ok in [
            "bridge.match",
            "vault.get",
            "vault.add",
            "vault.update",
            "cipher.totp_code",
            "bridge.config",
        ] {
            assert!(is_allowed(ok), "{ok} must be bridge-allowed");
        }
    }

    #[test]
    fn allowlist_includes_passkey_provider_surface() {
        // The browser WebAuthn client may run ceremonies and read passkey
        // metadata, but the desktop-only two-phase routes (echo holes by
        // design, ADR 0095) stay off the bridge.
        for ok in [
            "passkey.list",
            "passkey.provider_register",
            "passkey.provider_assert",
            "passkey.store_registered",
            "passkey.consume_assertion",
        ] {
            assert!(is_allowed(ok), "{ok} must be bridge-allowed");
        }
        for denied in ["passkey.finish_assert", "passkey.finish_register"] {
            assert!(!is_allowed(denied), "{denied} must stay desktop-only");
        }
    }

    #[test]
    fn tokens_are_unique() {
        let a = BridgeToken::generate();
        let b = BridgeToken::generate();
        assert_ne!(a.as_bytes(), b.as_bytes());
        assert_eq!(a.to_hex().len(), 64);
    }

    #[test]
    fn allowlist_has_no_duplicates() {
        let set: HashSet<&&str> = BRIDGE_ALLOWED_ACTIONS.iter().collect();
        assert_eq!(set.len(), BRIDGE_ALLOWED_ACTIONS.len());
    }

    #[test]
    fn fresh_entry_is_not_expired() {
        let e = BridgeTokenEntry::fresh();
        assert!(!e.is_expired());
    }

    #[test]
    fn entry_with_old_created_at_is_expired() {
        let now = BridgeTokenEntry::now();
        let long_ago = now.saturating_sub(BRIDGE_TOKEN_TTL_SECONDS + 1);
        let e = BridgeTokenEntry {
            token: BridgeToken::generate(),
            created: long_ago,
            reads_in_window: 0,
            window_started_at: now,
            matches_in_window: 0,
            match_window_started_at: now,
            search_hits: std::collections::HashMap::new(),
            hit_order: std::collections::VecDeque::new(),
            read_stamps: std::collections::VecDeque::new(),
        };
        assert!(e.is_expired(), "entry older than TTL must be expired");
    }
}
