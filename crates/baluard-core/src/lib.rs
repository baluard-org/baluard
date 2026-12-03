//! Baluard core library.
//!
//! Git-native password manager. Crypto, vault format, sync, key lifecycle.
//! See docs/adr/ for full design rationale.

pub mod biometric;
pub mod bridge;
pub mod crypto;
pub mod device_manager;
pub mod devices;
pub mod extract;
pub mod generator;
pub mod health;
pub mod hwkey;
pub mod import;
pub mod integrity;
pub mod ipc;
pub mod keys;
pub mod legacy;
pub mod nmh_register;
pub mod orgs;
pub mod paths;
pub mod providers;
pub mod recovery;
pub mod recovery_sheet;
pub mod secret_file;
pub mod sync;
pub mod sysdeps;
pub mod vault;

pub mod error;
pub mod types;
pub mod wire;

pub use error::BaluardError;

/// Library version, embedded in vault format headers.
pub const BALUARD_VERSION: u8 = 4;

/// The daemon's rejection for a token that fails verification. Shared so
/// the CLI's stale-cache retry matches the wire wording by symbol, not by
/// a second string literal.
pub const SESSION_TOKEN_INVALID: &str = "Invalid session token";

/// Previous envelope format versions still accepted on read for migration compatibility.
pub const BALUARD_VERSION_LEGACY_V3: u8 = 3;
pub const BALUARD_VERSION_LEGACY_V2: u8 = 2;

/// The daemon IPC wire contract version. Independent of
/// [`BALUARD_VERSION`] (the on-disk envelope format): the IPC protocol
/// breaks on its own schedule. Both sides enforce the [min, max] range
/// and refuse with an update-the-app message outside it. A wire break
/// bumps CURRENT and MAX together; raise MIN only once every shipped
/// client speaks the new floor.
pub const IPC_PROTOCOL_VERSION: u32 = 1;
pub const IPC_PROTOCOL_MIN: u32 = 1;
pub const IPC_PROTOCOL_MAX: u32 = 1;

/// True when OS-keyring access must be skipped: in-process unit tests
/// (`cfg(test)`), mobile targets where Swift/Kotlin own Keychain/Keystore
/// sharing, and any process carrying `BALUARD_DISABLE_KEYRING=1` (integration
/// tests that spawn the real daemon binary). On macOS an unsigned test binary
/// touching the user keychain triggers interactive authorization prompts,
/// which stalls tests until a human approves and pollutes the user's keychain
/// with test items. Keyring-backed paths fail closed to their file/keystore
/// fallbacks instead.
pub fn keyring_disabled() -> bool {
    cfg!(any(test, target_os = "android", target_os = "ios"))
        || std::env::var_os("BALUARD_DISABLE_KEYRING").is_some()
}

/// Current AEAD algorithm identifier: AES-256-GCM.
pub const ALG_AES_256_GCM: u16 = 0x0001;

/// Serializes tests that sandbox process-global env vars. Env mutation is
/// process-global, so every test redirecting a path env var holds this lock
/// for its whole body (see the same helper in baluard-runtime).
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::{Mutex, MutexGuard};

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) fn lock_env() -> MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }
}

// NOTE: the mobile UniFFI FFI surface lives in `crates/baluard-uniffi/`, NOT here.
// An earlier spike placed `mobile_version` / `mobile_generate_mnemonic` /
// `mobile_derive_key` directly in core; that was removed 2026-07-23 per plan
// §3.3 (single FFI boundary, keep core idiomatic Rust). The baluard-uniffi
// crate wraps core + runtime for mobile.
