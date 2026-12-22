//! UniFFI FFI surface for Baluard (Phase 1 spike).
//!
//! Goal of this spike: prove the toolchain end-to-end. Bind ONE pure
//! `baluard-core` function (BIP-39 recovery phrase generation — it's in core,
//! unlike the password generator which lives in the desktop frontend JS), wire
//! it through UniFFI proc-macros, and confirm:
//!   1. `baluard-core` / `baluard-runtime` types compile under the proc-macros.
//!   2. The generated Kotlin/Swift bindings are sane.
//!   3. The async path works (UniFFI async -> Kotlin `suspend`, one shared
//!      tokio runtime off the UI thread — see plan §3.3).
//!
//! This is deliberately NOT the full mobile API surface (that's Task #12). It
//! is the 2-3 day de-risk spike the plan §5 Phase 1 mandates before committing
//! a month to the real build.

uniffi::setup_scaffolding!();

mod hardware;
pub mod tether;

pub use tether::{
    MobileConsentPrompt, MobileInboundReply, MobileTether, MobileTetherBegin, MobileTetherPin,
    MobileTetherSas, MobileTetherState, TetherError,
};

/// Typed error for the mobile FFI surface.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum BaluardError {
    /// Network connection or transport failed.
    #[error("network error: {detail}")]
    Network { detail: String },

    /// Git provider error (OAuth, device flow, PAT validation, repo detection).
    #[error("provider error: {detail}")]
    Provider { detail: String },

    /// Master password verification failed (wrong password).
    #[error("wrong master password")]
    WrongPassword,

    /// Device keystore no longer matches the vault (reinstalled or
    /// re-cloned app, stale pairing). Re-pair the device from one that can
    /// open the vault, or unlock with the recovery phrase. This is NOT a
    /// wrong-password case.
    #[error("device unpaired: {detail}")]
    DeviceUnpaired { detail: String },

    /// Target resource or key not found.
    #[error("not found: {detail}")]
    NotFound { detail: String },

    /// A cryptographic operation failed (Argon2id KDF, keywrap verification, BIP-39 entropy).
    #[error("crypto error: {detail}")]
    Crypto { detail: String },

    /// A vault-layer operation failed (open, lock, cipher CRUD, TOTP).
    #[error("vault error: {detail}")]
    Vault { detail: String },

    /// A security key was required, missing, rejected, busy, or cancelled.
    #[error("security key: {detail}")]
    SecurityKey { detail: String },

    /// The vault's device key is sealed under a hardware security key:
    /// autofill cannot serve it from this process (no key transport), and
    /// unlocking the app does not change that. A 1.0 policy refusal, not
    /// an error to retry.
    #[error("this vault requires its security key")]
    SecurityKeyRequired,

    /// Initializing a new vault on disk failed (device keys, keywrap, manifest).
    #[error("vault creation failed: {detail}")]
    Creation { detail: String },

    /// Invalid input at the FFI boundary (KEK not 32 bytes, generator config).
    #[error("invalid input: {detail}")]
    InvalidInput { detail: String },
}

impl From<uniffi::UnexpectedUniFFICallbackError> for BaluardError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::SecurityKey { detail: e.reason }
    }
}

impl From<baluard_core::error::CryptoError> for BaluardError {
    fn from(e: baluard_core::error::CryptoError) -> Self {
        Self::Crypto {
            detail: e.to_string(),
        }
    }
}

impl From<baluard_core::generator::GenerateError> for BaluardError {
    fn from(e: baluard_core::generator::GenerateError) -> Self {
        Self::InvalidInput {
            detail: e.to_string(),
        }
    }
}

fn security_key_detail(error: &baluard_core::error::BaluardError) -> Option<String> {
    if baluard_core::error::is_hardware_error(error)
        || matches!(
            error,
            baluard_core::error::BaluardError::Vault(
                baluard_core::error::VaultError::Metadata(detail)
            ) if detail.starts_with("security key:")
        )
    {
        Some(error.to_string())
    } else {
        None
    }
}

impl From<baluard_core::error::BaluardError> for BaluardError {
    fn from(e: baluard_core::error::BaluardError) -> Self {
        if let Some(detail) = security_key_detail(&e) {
            return Self::SecurityKey { detail };
        }
        match e {
            baluard_core::error::BaluardError::Crypto(ce) => Self::Crypto {
                detail: ce.to_string(),
            },
            baluard_core::error::BaluardError::Vault(ve) => match ve {
                baluard_core::error::VaultError::NotFound(msg) => Self::NotFound { detail: msg },
                baluard_core::error::VaultError::DeviceUnpaired(msg) => {
                    Self::DeviceUnpaired { detail: msg }
                }
                baluard_core::error::VaultError::Metadata(msg) => Self::Vault { detail: msg },
                baluard_core::error::VaultError::Corrupt(msg) => Self::Vault { detail: msg },
                baluard_core::error::VaultError::NotInitialized => Self::Vault {
                    detail: "Vault not initialized".to_string(),
                },
                other => Self::Vault {
                    detail: other.to_string(),
                },
            },
            baluard_core::error::BaluardError::Key(ke) => Self::Crypto {
                detail: ke.to_string(),
            },
            baluard_core::error::BaluardError::Sync(se) => Self::Network {
                detail: se.to_string(),
            },
            baluard_core::error::BaluardError::Provider(pe) => Self::Provider {
                detail: pe.to_string(),
            },
            other => Self::Vault {
                detail: other.to_string(),
            },
        }
    }
}

// The runtime returns `String` errors; map them to the vault-layer variant.
impl From<String> for BaluardError {
    fn from(detail: String) -> Self {
        Self::Vault { detail }
    }
}

impl From<baluard_runtime::error::RuntimeError> for BaluardError {
    fn from(e: baluard_runtime::error::RuntimeError) -> Self {
        use baluard_runtime::error::RuntimeError;
        match e {
            RuntimeError::WrongPassword => Self::WrongPassword,
            RuntimeError::NotFound(detail) => Self::NotFound { detail },
            RuntimeError::InvalidInput(detail) => Self::InvalidInput { detail },
            RuntimeError::Core(ce) => Self::from(ce),
            other => Self::Vault {
                detail: other.to_string(),
            },
        }
    }
}

/// Library version (embedded in vault format headers).
#[uniffi::export]
pub fn mobile_version() -> u32 {
    baluard_core::BALUARD_VERSION as u32
}

/// Set the platform-specific data directory (used by Android/iOS to point at app storage).
#[uniffi::export]
pub fn init_data_dir(data_dir: String) {
    // Install the OS-keyring keystore (BL0126). keyring 4 has no
    // Android/iOS default store, so this is a no-op on mobile today;
    // the gate keeps the install honest if a mobile backend appears.
    // Where the keyring is unavailable, identity sealing uses the
    // passphrase mode, as on headless desktop.
    if baluard_core::vault::creation::keyring_keystore_available() {
        baluard_core::vault::creation::set_global_keystore(std::sync::Arc::new(
            baluard_core::vault::creation::KeyringKeystore,
        ));
    }
    // SAFETY: set_var is not thread-safe; the mobile host must call this during startup before any worker thread reads the environment.
    unsafe { std::env::set_var("BALUARD_DATA_DIR", data_dir) };
}

/// Install the provider-token encryption key (M3). The mobile app calls
/// this ONCE at startup, before any provider flow. On Android the key is a
/// random 32-byte secret unwrapped at runtime by a non-exportable
/// AndroidKeystore key. Without it, provider tokens fall back to the
/// plaintext 0600 file (headless/test environments only).
#[uniffi::export]
pub fn set_token_encryption_key(key: Vec<u8>) -> Result<(), BaluardError> {
    let k: [u8; 32] = key
        .try_into()
        .map_err(|v: Vec<u8>| BaluardError::InvalidInput {
            detail: format!("token encryption key must be 32 bytes, got {}", v.len()),
        })?;
    baluard_core::providers::token::set_token_encryption_key(k);
    Ok(())
}

/// Outcome of a user-triggered pull: the stable tag the toast matrix
/// classifies, plus the scrubbed failure cause when one exists.
#[derive(uniffi::Record)]
pub struct SyncPullOutcome {
    pub tag: String,
    pub detail: Option<String>,
}

/// A 24-word BIP-39 recovery phrase. Mirrors `baluard_core::recovery::RecoveryPhrase`
/// but flattened to a plain String for the FFI boundary (the internal type
/// holds zeroized entropy that UniFFI can't cross with the zeroize guarantee).
#[derive(uniffi::Record)]
pub struct MobileRecoveryPhrase {
    /// Space-separated 24 words.
    pub phrase: String,
}

/// Generate a fresh random 24-word BIP-39 recovery phrase. Uses `OsRng` under
/// the hood (never `Math.random` — same crypto-strong path as desktop).
#[uniffi::export]
pub fn generate_recovery_phrase() -> Result<MobileRecoveryPhrase, BaluardError> {
    let rp = baluard_core::recovery::RecoveryPhrase::generate()?;
    Ok(MobileRecoveryPhrase {
        phrase: rp.phrase(),
    })
}

/// Pre-unlock kit recovery on a fresh device (family-spaces §7): the
/// phrase unwraps the kit, a new per-device master password is minted by
/// the recoverer, and the device binds to a fresh member row (Owner when
/// no live admin row exists, else Admin). Path-only by design - no vault
/// needs to be open. Returns the recovered device id.
#[uniffi::export(async_runtime = "tokio")]
pub async fn recover_kit_for_path(
    vault_path: String,
    phrase: String,
    new_password: String,
    device_name: String,
) -> Result<String, BaluardError> {
    if new_password.chars().count() < 8 {
        return Err(BaluardError::InvalidInput {
            detail: "password must be at least 8 characters".into(),
        });
    }
    if device_name.trim().is_empty() {
        return Err(BaluardError::InvalidInput {
            detail: "device name must not be empty".into(),
        });
    }
    if device_name.contains(['\n', '\r']) {
        return Err(BaluardError::InvalidInput {
            detail: "device name must not contain newlines".into(),
        });
    }
    let path = std::path::PathBuf::from(vault_path);
    tokio::task::spawn_blocking(move || {
        baluard_core::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &path,
            &phrase,
            &new_password,
            &device_name,
        )
        .map(|id| id.to_string())
        .map_err(|e| BaluardError::Vault {
            detail: e.to_string(),
        })
    })
    .await
    .map_err(|e| BaluardError::Vault {
        detail: format!("kit recovery failed: {e}"),
    })?
}

/// Render the recovery sheet (TXT or one-page PDF) for the mobile export
/// surface. Same renderer as desktop (D77): one writer, three consumers.
/// `format` is "txt" or "pdf"; `phrase` is the space-separated 24 words.
/// Returns raw file bytes — the platform side writes them through its
/// document picker (SAF on Android), so no filesystem path crosses the FFI.
#[uniffi::export]
pub fn recovery_sheet_bytes(
    format: String,
    title: String,
    warning: String,
    phrase: String,
) -> Result<Vec<u8>, BaluardError> {
    use baluard_core::recovery_sheet::{RecoverySheet, SheetFormat};

    let sheet_format = match format.as_str() {
        "txt" => SheetFormat::Txt,
        "pdf" => SheetFormat::Pdf,
        other => {
            return Err(BaluardError::InvalidInput {
                detail: format!("unknown recovery sheet format: {other}"),
            });
        }
    };
    let words: Vec<&str> = phrase.split_whitespace().collect();
    // The sheet layout is a fixed 2x12 grid; fail closed on anything else
    // (same gate as the desktop Tauri command).
    if words.len() != 24 {
        return Err(BaluardError::InvalidInput {
            detail: format!(
                "recovery phrase must have exactly 24 words, got {}",
                words.len()
            ),
        });
    }
    let sheet = RecoverySheet {
        title: &title,
        warning: &warning,
        words: &words,
    };
    Ok(match sheet_format {
        SheetFormat::Txt => sheet.to_txt().into_bytes(),
        SheetFormat::Pdf => sheet.to_pdf(),
    })
}

/// Open a passphrase-guest reveal (S2 IS-6, G4): the host-level,
/// vault-agnostic shared-file leg. Pure compute — bytes in, an Argon2id
/// derivation over the user-supplied passphrase, fields out; nothing on
/// disk is touched and no vault is needed (the crypto gates the payload:
/// a wrong passphrase is a GCM failure). `reveal_b64` is the base64 of
/// the .baluard-share file. Returns the OpenedReveal JSON. Runs off the
/// UI thread via `spawn_blocking`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn open_shared_guest(
    reveal_b64: String,
    passphrase: String,
) -> Result<String, BaluardError> {
    tokio::task::spawn_blocking(move || {
        if reveal_b64.len() > baluard_core::vault::reveals::MAX_REVEAL_FILE_BYTES * 2 {
            return Err(BaluardError::Vault {
                detail: "That file is too large to be a shared item.".to_string(),
            });
        }
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(reveal_b64.trim())
            .map_err(|_| BaluardError::InvalidInput {
                detail: "Not a valid shared file.".to_string(),
            })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let opened = baluard_core::vault::reveals::open_guest_reveal(&bytes, &passphrase, now)
            .map_err(|e| BaluardError::Vault {
                detail: e.to_string(),
            })?;
        serde_json::to_string(&opened).map_err(|e| BaluardError::Vault {
            detail: e.to_string(),
        })
    })
    .await
    .map_err(|e| BaluardError::Vault {
        detail: format!("shared-file task failed: {e}"),
    })?
}

/// Derive KEK for a specific vault on disk by reading its own `meta/kdf-params.json`
/// (no hardcoded params or salt truncation; fixes mobile autofill KDF mismatch).
#[uniffi::export(async_runtime = "tokio")]
pub async fn derive_kek_for_vault(
    vault_path: String,
    password: String,
) -> Result<Vec<u8>, BaluardError> {
    tokio::task::spawn_blocking(move || {
        let p = std::path::Path::new(&vault_path);
        let kdf_json = std::fs::read_to_string(p.join("meta/kdf-params.json")).map_err(|e| {
            BaluardError::InvalidInput {
                detail: format!("reading kdf params: {e}"),
            }
        })?;
        let params = baluard_core::crypto::kdf::parse_kdf_params(&kdf_json)?;
        let key = baluard_core::crypto::kdf::derive_kek(&password, &params)?;
        Ok(key.to_vec())
    })
    .await
    .map_err(|e| BaluardError::Crypto {
        detail: e.to_string(),
    })?
}

// ── Vault lifecycle (plan §3.2/§3.3, Phase 2 auth) ──────────────────────
// Mobile hosts the runtime in-process. `MobileVault` wraps a single
// `Arc<VaultState>` (the per-vault orchestration unit extracted in Phase 0).
// Multi-vault `VaultHost` support lands when the desktop VaultSwitcher UI is
// ported; the primary mobile case is one vault at a time.
//
// Concurrency model: the runtime's methods are async (tokio RwLock). These FFI
// methods are `async` too (UniFFI async -> Kotlin `suspend` / Swift `async`,
// driven off the UI thread per plan §3.3). The Argon2id KDF inside
// `VaultState::unlock` is CPU-heavy (32-256 MiB depending on profile); the parked shared
// tokio Runtime absorbs it. Mirrors the daemon's pattern (no extra
// spawn_blocking) — see `state.rs::unlock` comment.

/// True when a runtime error is a rejected master-password proof, in any
/// of the shapes the domain layers return it in.
pub(crate) fn is_password_guess_error(error: &baluard_runtime::error::RuntimeError) -> bool {
    match error {
        baluard_runtime::error::RuntimeError::WrongPassword => true,
        baluard_runtime::error::RuntimeError::Core(baluard_core::error::BaluardError::Vault(
            baluard_core::error::VaultError::PasswordMismatch,
        )) => true,
        baluard_runtime::error::RuntimeError::Core(baluard_core::error::BaluardError::Vault(
            baluard_core::error::VaultError::Corrupt(m),
        )) => m.contains("master password incorrect"),
        _ => false,
    }
}

pub(crate) fn map_unlock_error(error: baluard_core::error::BaluardError) -> BaluardError {
    match &error {
        baluard_core::error::BaluardError::Vault(
            baluard_core::error::VaultError::PasswordMismatch,
        ) => BaluardError::WrongPassword,
        baluard_core::error::BaluardError::Vault(baluard_core::error::VaultError::Corrupt(m))
            if m.contains("master password incorrect") =>
        {
            BaluardError::WrongPassword
        }
        _ => error.into(),
    }
}

/// Opaque handle to an open vault session. Created by [`open_vault`] or
/// [`create_vault`]; held by reference on the Kotlin/Swift side. Cheap to
/// clone internally (wraps an `Arc`).
#[derive(uniffi::Object)]
pub struct MobileVault {
    state: std::sync::Arc<baluard_runtime::VaultState>,
}

/// Lightweight cipher metadata for the vault list. Primitive fields only (no
/// core types cross the FFI) so core stays free of UniFFI annotations. The
/// full typed `CipherKind` enum (plan §3.3) lands before the §10 security
/// review; until then `cipher_type` is a lowercase string like "login".
#[derive(uniffi::Record)]
pub struct MobileCipherMeta {
    pub id: String,
    pub name: String,
    /// Lowercase cipher type label ("login", "card", "identity", "sshkey",
    /// "securenote", "bankaccount", "driverslicense", "passport").
    pub cipher_type: String,
    pub favorite: bool,
    /// Login username (if any) for quick display in the list; None otherwise.
    pub username: Option<String>,
    /// Tags for filtering (sidebar pills on desktop).
    pub tags: Vec<String>,
    /// Folder id (if any) for folder filtering; resolved to a name via
    /// `list_folders` on the Kotlin side.
    pub folder_id: Option<String>,
    /// Collection id (if any) — set for ciphers living inside a shared
    /// collection directory; drives the Shared section filter.
    pub collection_id: Option<String>,
    /// Archived entries are hidden from the mobile list.
    pub archived: bool,
    /// Signing keys: earliest expiry across the chain (unix seconds), for
    /// the read-time list badge.
    pub expires_at: Option<u64>,
}

impl From<baluard_core::types::CipherMeta> for MobileCipherMeta {
    fn from(m: baluard_core::types::CipherMeta) -> Self {
        Self {
            id: m.id.to_string(),
            name: m.name,
            cipher_type: format!("{:?}", m.cipher_type).to_lowercase(),
            favorite: m.favorite,
            username: m.username,
            tags: m.tags,
            folder_id: m.folder_id.map(|u| u.to_string()),
            collection_id: m.collection_id.map(|u| u.to_string()),
            archived: m.archived,
            expires_at: m.expires_at,
        }
    }
}

/// Coordinator status snapshot (plan §3.5). Drives the mobile sync indicator:
/// `active` false = no remote/provider; `state` is the lowercase coordinator
/// state (idle/dirty/syncing/offline/needsdecision); `pending` is the
/// debounce-window mutation count; `last_sync` is unix seconds or None.
#[derive(uniffi::Record)]
pub struct MobileSyncStatus {
    pub active: bool,
    pub state: String,
    pub last_sync: Option<u64>,
    pub pending: u32,
}

#[uniffi::export(async_runtime = "tokio")]
impl MobileVault {
    /// Unlock the vault with the master password. Derives the KEK via Argon2id,
    /// verifies the keywrap + canaries, and activates the auto-sync coordinator
    /// (if the vault has a remote). Heavy: runs the KDF on the shared runtime.
    pub async fn unlock(&self, master_password: String) -> Result<(), BaluardError> {
        let _operation = crate::hardware::MOBILE_OPERATION_LOCK.lock().await;
        self.state
            .unlock(&master_password)
            .await
            .map_err(map_unlock_error)
    }

    /// Lock the vault: zeroizes in-memory keys, clears the session token,
    /// deactivates auto-sync. The on-disk vault is untouched.
    pub async fn lock(&self) -> Result<(), BaluardError> {
        Ok(self.state.lock().await?)
    }

    /// **Autofill / extension quick-unlock path (plan §3.2).** Unlocks with a
    /// pre-derived KEK, SKIPPING the Argon2id KDF. The caller retrieves the
    /// biometric-gated KEK from the platform keychain (StrongBox / Secure
    /// Enclave) and passes it here. The master-password KDF never runs in the
    /// memory-capped autofill process (OOM guard — a 32-256 MiB KDF would OOM
    /// an Android AutofillService or iOS credential extension).
    ///
    /// SECURITY: the [kek] is the Argon2id output over the master password
    /// (NOT the password itself). Treat as sensitive at the FFI boundary.
    pub async fn unlock_with_kek(&self, kek: Vec<u8>) -> Result<(), BaluardError> {
        let _operation = crate::hardware::MOBILE_OPERATION_LOCK.lock().await;
        // Zeroize both copies: the FFI buffer and the fixed-size array.
        let kek = zeroize::Zeroizing::new(kek);
        let mut arr = zeroize::Zeroizing::new([0u8; 32]);
        if kek.len() != 32 {
            return Err(BaluardError::InvalidInput {
                detail: "KEK must be exactly 32 bytes".to_string(),
            });
        }
        arr.copy_from_slice(&kek);
        // Lean landing: no autosync/sweep tail (the memory-capped
        // autofill process shares this method and must not sync). The
        // main app arms its coordinator itself via
        // activate_autosync_after_remote after this returns.
        Ok(self.state.auth().unlock_with_kek(&arr, true).await?)
    }

    /// Whether the vault currently holds an unlocked handle in memory.
    pub async fn is_unlocked(&self) -> bool {
        self.state.is_unlocked().await
    }

    /// ADR 0102: the app layer gates the unlock-time auto-sync tail on the
    /// subscription entitlement. Default is on; the play flavor turns it off
    /// while locked, and off also stops a loop an earlier entitled unlock started.
    pub async fn set_autosync_allowed(&self, allowed: bool) {
        self.state.sync().set_autosync_allowed(allowed).await;
    }

    /// ADR 0129: mobile pushes sync-after-change, Wi-Fi-only, and live metered
    /// state so runtime nudges honor the same gates as the host coordinator.
    pub async fn set_nudge_policy(
        &self,
        sync_after_change: bool,
        wifi_only: bool,
        network_metered: bool,
    ) {
        self.state
            .sync()
            .set_nudge_policy(sync_after_change, wifi_only, network_metered)
            .await;
    }

    // ── Cipher CRUD (Phase 3 list/detail + Phase 4 edit/TOTP) ────────────
    // The runtime's get/add/update ciphers use JSON strings (the daemon wire
    // format — see AGENTS.md "Daemon Wire Format"). We pass those through the
    // FFI as `String` for now; mobile parses in Kotlin. The plan §3.3 typed
    // `CipherKind` UniFFI enum (preserves invalid-states-unrepresentable) is a
    // refinement that lands before the §10 security review.

    /// List all ciphers' metadata (id, name, type, favorite, username).
    /// Lightweight: no decryption of field values, just the index.
    pub async fn list_ciphers(&self) -> Result<Vec<MobileCipherMeta>, BaluardError> {
        let metas = self.state.ciphers().list_cipher_meta().await?;
        Ok(metas.into_iter().map(MobileCipherMeta::from).collect())
    }

    /// Get a single cipher as a JSON string (the daemon wire format: nested
    /// `kind` object + flat top-level fields). `decrypt` true returns field
    /// values (password, notes); false returns masked/placeholder values.
    pub async fn get_cipher(&self, id: String, decrypt: bool) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().get_cipher(&id, decrypt).await?)
    }

    /// Import entries from an external password manager (G2, one parser
    /// set for every surface). [data] is the raw file payload — text
    /// formats UTF-8, 1PUX binary. Returns the daemon-shaped summary
    /// JSON: {imported, skipped, folders_created, errors}.
    pub async fn import_data(&self, format: String, data: Vec<u8>) -> Result<String, BaluardError> {
        use baluard_core::import::ImportFormat;
        let fmt = ImportFormat::from_name(&format).ok_or_else(|| BaluardError::InvalidInput {
            detail: format!("unknown import format: {format}"),
        })?;
        let parsed = match fmt {
            ImportFormat::BaluardEncrypted => {
                return Err(BaluardError::InvalidInput {
                    detail: "use import_encrypted_backup for .bldbak containers".to_string(),
                });
            }
            ImportFormat::OnePassword1pux => baluard_core::import::onepassword_1pux::parse(&data),
            _ => {
                let text = String::from_utf8(data).map_err(|_| BaluardError::InvalidInput {
                    detail: "import file is not valid UTF-8".to_string(),
                })?;
                match fmt {
                    ImportFormat::BaluardJson => {
                        let result = match baluard_core::import::baluard_json::parse_backup(&text) {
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
                    ImportFormat::BaluardEncrypted => unreachable!("handled above"),
                    ImportFormat::BwJson => baluard_core::import::bw_json::parse(&text),
                    ImportFormat::BwCsv => baluard_core::import::bw_csv::parse(&text),
                    ImportFormat::ChromeCsv => baluard_core::import::chrome_csv::parse(&text),
                    ImportFormat::FirefoxCsv => baluard_core::import::firefox_csv::parse(&text),
                    ImportFormat::LastPassCsv => baluard_core::import::lastpass_csv::parse(&text),
                    ImportFormat::OnePasswordCsv => {
                        baluard_core::import::onepassword_csv::parse(&text)
                    }
                    ImportFormat::KeePassXml => baluard_core::import::keepass_xml::parse(&text),
                    ImportFormat::OnePassword1pux => unreachable!("matched above"),
                }
            }
        };
        let __out = self
            .state
            .ciphers()
            .import_ciphers(parsed)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Export the vault in one of three shapes: "baluard" (the Baluard
    /// backup — full-fidelity JSON in our own format, the default),
    /// "bw-json" (Bitwarden JSON, for moving to other apps) or "bw-csv"
    /// (Bitwarden CSV, logins only). All returned strings are UNENCRYPTED —
    /// the caller owns where they land. Space export policy (viewer rules)
    /// is enforced runtime-side and fails closed.
    pub async fn export_data(&self, format: String) -> Result<String, BaluardError> {
        match format.as_str() {
            "baluard" | "baluard-backup" | "baluard.vault" => self
                .state
                .ciphers()
                .export_backup_json()
                .await
                .map_err(|e| BaluardError::Vault { detail: e }),
            "bw-json" => self
                .state
                .ciphers()
                .export_bw_json()
                .await
                .map_err(|e| BaluardError::Vault { detail: e }),
            "bw-csv" => self
                .state
                .ciphers()
                .export_bw_csv()
                .await
                .map_err(|e| BaluardError::Vault { detail: e }),
            other => Err(BaluardError::InvalidInput {
                detail: format!("unknown export format: {other}"),
            }),
        }
    }

    /// Export the vault as an ENCRYPTED backup (.bldbak container,
    /// docs/adr/0099-encrypted-backup.md): the full-fidelity v1 payload inside a
    /// passphrase-protected AES-256-GCM/Argon2id container. The file key
    /// derives ONLY from the passphrase — no vault key material enters the
    /// file — so the bytes restore into ANY Baluard vault. Auto-verifies in
    /// memory before returning.
    pub async fn export_encrypted_backup(
        &self,
        passphrase: String,
    ) -> Result<EncryptedBackup, BaluardError> {
        let (container, entries) = self
            .state
            .ciphers()
            .export_backup_encrypted(&passphrase)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        Ok(EncryptedBackup { container, entries })
    }

    /// Decrypt + import an encrypted backup. Wrong passphrase and corruption
    /// are one error by design ("wrong password or damaged file").
    pub async fn import_encrypted_backup(
        &self,
        passphrase: String,
        container: Vec<u8>,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .ciphers()
            .import_backup_encrypted(&passphrase, &container)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Master-password re-prompt verification (G18). Opens a TEMPORARY
    /// handle and actually verifies the password — unlike [Self::unlock],
    /// which short-circuits Ok on an already-unlocked vault and would
    /// accept ANY password here. Wrong password maps to
    /// [BaluardError::WrongPassword]; failures burn the shared per-vault
    /// rate-limit budget by design. Returns the grant expiry (unix
    /// seconds) from the runtime's 30s window.
    pub async fn reprompt_verify(&self, master_password: String) -> Result<u64, BaluardError> {
        // Same per-vault attempt limiter the daemon wire route claims —
        // the in-process surface had none, so a holder of an unlocked
        // session could guess at Argon2id speed (BL0130).
        let vault_key = self.state.vault_path.to_string_lossy().into_owned();
        let permit = match baluard_runtime::rate_limit::global().claim_attempt(&vault_key) {
            baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
            baluard_runtime::rate_limit::ClaimResult::InFlight => {
                return Err(BaluardError::Vault {
                    detail: "Another verification attempt is already in progress. Please wait."
                        .into(),
                });
            }
            baluard_runtime::rate_limit::ClaimResult::Backoff(d)
            | baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
                return Err(BaluardError::Vault {
                    detail: format!(
                        "Too many failed attempts. Wait {}s before retrying.",
                        d.as_secs()
                    ),
                });
            }
        };
        let res = self.state.auth().reprompt_verify(&master_password).await;
        match res {
            Ok(grant) => {
                permit.commit_success();
                Ok(grant)
            }
            Err(e) if is_password_guess_error(&e) => {
                permit.commit_failure();
                Err(BaluardError::WrongPassword)
            }
            Err(e) => {
                permit.commit_neutral();
                Err(BaluardError::from(e))
            }
        }
    }

    // ── Security lifecycle (G3/G5/G6): rotation, fleet, kit ──
    // Thin wrappers over the same runtime calls the daemon routes use;
    // the ceremony gates live in core, not here.

    /// Rotate the recovery phrase (D74 ceremony: current master password
    /// in, new 24 words out exactly once). Flipped Spaces refuse here and
    /// must use the Space Recovery Kit. Returns {phrase}.
    pub async fn rotate_recovery_phrase(
        &self,
        old_password: String,
    ) -> Result<String, BaluardError> {
        // Same limiter discipline as reprompt_verify above.
        let vault_key = self.state.vault_path.to_string_lossy().into_owned();
        let permit = match baluard_runtime::rate_limit::global().claim_attempt(&vault_key) {
            baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
            baluard_runtime::rate_limit::ClaimResult::InFlight => {
                return Err(BaluardError::Vault {
                    detail: "Another verification attempt is already in progress. Please wait."
                        .into(),
                });
            }
            baluard_runtime::rate_limit::ClaimResult::Backoff(d)
            | baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
                return Err(BaluardError::Vault {
                    detail: format!(
                        "Too many failed attempts. Wait {}s before retrying.",
                        d.as_secs()
                    ),
                });
            }
        };
        let res = self
            .state
            .auth()
            .rotate_recovery_phrase(&old_password)
            .await;
        match res {
            Ok(json) => {
                permit.commit_success();
                self.nudge_after_tracked_mutation().await;
                Ok(json)
            }
            Err(e) if is_password_guess_error(&e) => {
                permit.commit_failure();
                Err(BaluardError::WrongPassword)
            }
            Err(e) => {
                permit.commit_neutral();
                Err(BaluardError::from(e))
            }
        }
    }

    /// Custom-remote credentials: store or update the device-local files.
    /// Payload JSON: {host, token?, username?, ssh_passphrase?, ssh_key_b64?};
    /// present fields update, an empty string clears. Not a cover mutation:
    /// the artifacts are gitignored device-local state.
    pub async fn git_credentials_set(&self, payload: String) -> Result<String, BaluardError> {
        self.state
            .sync()
            .git_credentials_set(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// The vault's origin remote URL, for credential and sync UIs.
    pub async fn git_remote_url(&self) -> Result<String, BaluardError> {
        self.state
            .sync()
            .git_remote_url()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// G16: create-or-reuse this vault's private repo on the connected
    /// provider and wire it as the sync remote (origin, first push,
    /// registry entry). Self-heals a repo left over from a prior
    /// attempt. Returns {status, repo, provider}. Vault must be
    /// unlocked (the first push signs a commit).
    pub async fn setup_sync(
        &self,
        provider: MobileProvider,
        repo_name: String,
        clone_url: Option<String>,
    ) -> Result<String, BaluardError> {
        if !self.state.is_unlocked().await {
            return Err(BaluardError::Vault {
                detail: "Vault is locked. Unlock first.".into(),
            });
        }
        let seal = self.state.devkey_seal().await;
        let device_id = self.state.device_id().await;
        let new = baluard_runtime::providers::setup_sync_remote(
            &self.state.vault_path,
            seal,
            baluard_core::providers::Provider::from(provider),
            &repo_name,
            clone_url,
            &device_id,
        )
        .await
        .map_err(|e| BaluardError::Vault { detail: e })?;
        // The unlock-time autosync activation skipped this vault (no remote
        // yet at unlock); arm it now so debounced mutation nudges actually
        // push instead of silently no-opping.
        self.state.sync().activate_autosync_after_remote().await;
        Ok(new)
    }

    /// Custom-remote setup: wire a user-supplied repository URL as the
    /// sync remote. No provider token, no repo creation — credentials
    /// were stored device-side via git_credentials_set and the sync
    /// engine reads them at transport time. Vault must be unlocked (the
    /// first push signs a commit).
    pub async fn setup_sync_custom(&self, clone_url: String) -> Result<String, BaluardError> {
        if !self.state.is_unlocked().await {
            return Err(BaluardError::Vault {
                detail: "Vault is locked. Unlock first.".into(),
            });
        }
        let seal = self.state.devkey_seal().await;
        let device_id = self.state.device_id().await;
        let new = baluard_runtime::providers::setup_sync_remote_custom(
            &self.state.vault_path,
            seal,
            clone_url,
            &device_id,
        )
        .await
        .map_err(|e| BaluardError::Vault { detail: e })?;
        self.state.sync().activate_autosync_after_remote().await;
        Ok(new)
    }

    /// Local-folder sync setup (ADR 0112): initialize or open a bare repo
    /// inside `folder_path` (or an app-private SAF / iCloud mirror) and push.
    pub async fn setup_sync_folder(&self, folder_path: String) -> Result<String, BaluardError> {
        if !self.state.is_unlocked().await {
            return Err(BaluardError::Vault {
                detail: "Vault is locked. Unlock first.".into(),
            });
        }
        let seal = self.state.devkey_seal().await;
        let device_id = self.state.device_id().await;
        let new = baluard_runtime::providers::setup_sync_remote_folder(
            &self.state.vault_path,
            seal,
            std::path::Path::new(&folder_path),
            &device_id,
        )
        .await
        .map_err(|e| BaluardError::Vault { detail: e })?;
        self.state.sync().activate_autosync_after_remote().await;
        Ok(new)
    }

    /// Fleet snapshot: {devices: [{name, device_id, enrolled_at, ...}],
    /// total}. Key material is masked daemon-side.
    pub async fn devices_list(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Revoke another device and rekey: rotates the Root Key, re-encrypts
    /// ciphers, and writes the keywrap. Heavy on-device crypto; the caller
    /// should surface a busy state. Refuses the current device.
    pub async fn device_revoke(&self, device_id: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .devices()
            .device_revoke(&device_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Space Recovery Kit status: {enabled}.
    pub async fn space_kit_status(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .space_kit_status()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Enable (or enable-over, which may arm the fixed-threshold
    /// approval). Returns {phrase} shown exactly once.
    pub async fn space_kit_enable(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .space_kit_enable()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Disable the kit (may arm the fixed-threshold approval).
    /// Returns {removed}.
    pub async fn space_kit_disable(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .space_kit_disable()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    // ── G13/G19/G21: space groups, password health, vault avatar ──
    // Thin JSON pass-throughs over the runtime state methods; payload
    // and response shapes match the daemon routes (groups.*, vault.health,
    // vault.avatar.get/set) so GUIs stay wire-compatible.

    /// List user groups. Returns {"groups": [{id, name, members: [uuid]}]}.
    pub async fn groups_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .groups_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Create a group. Payload {"name"}. Returns {"id"}.
    pub async fn group_create(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .group_create(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Rename a group. Payload {"id", "name"}.
    pub async fn group_rename(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .group_rename(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Delete a group. The group's grant rows are pruned from every
    /// collection, so access given only through this group is removed.
    /// Payload {"id"}.
    pub async fn group_delete(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .group_delete(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Add a member to a group. Payload {"id", "member_id"}.
    pub async fn group_member_add(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .group_member_add(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Remove a member from a group. Payload {"id", "member_id"}.
    pub async fn group_member_remove(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .group_member_remove(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Password health report: {"weak": [...], "reused": [...], "old": [...]}
    /// with entries {cipher_id, name, reason}. Decrypts the whole vault.
    pub async fn health_report(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .health_report()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Vault avatar as base64 ("" when none). Decrypts meta/avatar.enc,
    /// migrating legacy plaintext on managing devices.
    pub async fn avatar_get(&self) -> Result<String, BaluardError> {
        self.state
            .avatar_get()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Set the vault avatar. Payload {"data": "<base64>", "ext": "png|jpg|jpeg|gif|webp"};
    /// empty data removes it. Managing devices only; ~256KB decoded cap.
    pub async fn avatar_set(&self, payload: String) -> Result<(), BaluardError> {
        self.state
            .avatar_set(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Open a one-shot shared package (S2 IS-3): imports the entry into
    /// this vault. `package_b64` is the base64 of the .baluard-share file.
    /// Returns the import summary JSON ({item_name, sender, ...}).
    pub async fn import_shared_package(&self, package_b64: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .import_item_package(&package_b64)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Open a contact-key reveal (S2 IS-6): view-only, nothing is added
    /// to the vault. `reveal_b64` is the base64 of the .baluard-share
    /// file. Returns the OpenedReveal JSON (TOTP seed never crosses this
    /// boundary; only the current code does).
    pub async fn open_shared_contact(&self, reveal_b64: String) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .open_contact_reveal(&reveal_b64)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Export one of this vault's logins as a passphrase-guest reveal
    /// file (S2 IS-6, the export half of the share round trip). Returns
    /// `{reveal, passphrase}` JSON: `reveal` is the base64 of the
    /// .baluard-share file bytes (save via the platform saver), and the
    /// passphrase opens it — it travels by voice, never beside the file.
    /// Guest reveals are Login-only and ride the opt-in guest door.
    pub async fn export_guest_reveal(
        &self,
        cipher_id: String,
        expires_at: u64,
        include_totp: bool,
    ) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .export_guest_reveal(&cipher_id, expires_at, include_totp)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Autofill credential query (Phase 6, plan D1/D2/D4). Match vault
    /// logins against a fill target: `https://...` for web fills,
    /// `androidapp://com.pkg` for native app fills. Returns a JSON object
    /// `{matches: [...], app_suggestions: [{domain, matches}]}` ranked
    /// favorites-first; passwords NEVER cross this boundary (fetch the
    /// chosen cipher via `get_cipher`). `app_suggestions` carries the
    /// path-B app-to-web flow (empty unless suggest_app_logins is on).
    pub async fn autofill_query(&self, target: String) -> Result<String, BaluardError> {
        if baluard_core::vault::device_privkey::file_kind(
            &self.state.vault_path.join("meta/device-privkey.json"),
        ) == baluard_core::vault::device_privkey::PrivkeyFileKind::SealedHw
        {
            return Err(BaluardError::SecurityKeyRequired);
        }
        Ok(self.state.ciphers().autofill_query(&target).await?)
    }

    /// Record a user TRUST decision for a (package, domain) pairing
    /// (path B app-to-web matching). Web-saved logins for `domain` may
    /// then fill inside the native app `package`.
    pub async fn autofill_app_trust(
        &self,
        package: String,
        domain: String,
    ) -> Result<(), BaluardError> {
        Ok(self
            .state
            .ciphers()
            .autofill_app_trust_set(&package, &domain, true)
            .await?)
    }

    /// Record a user REJECTION for a (package, domain) pairing: the picker
    /// never suggests the pairing again.
    pub async fn autofill_app_reject(
        &self,
        package: String,
        domain: String,
    ) -> Result<(), BaluardError> {
        Ok(self
            .state
            .ciphers()
            .autofill_app_trust_set(&package, &domain, false)
            .await?)
    }

    /// Add a new cipher (JSON payload per the daemon wire format). Returns the
    /// new cipher's JSON (with generated id, tier, epoch).
    pub async fn add_cipher(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().add_cipher(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Update an existing cipher (JSON payload). Parses `kind` from the
    /// payload (does NOT clone the existing kind).
    pub async fn update_cipher(&self, payload: String) -> Result<(), BaluardError> {
        self.state.ciphers().update_cipher(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Convert a cipher to another type (ADR 0125). Payload is
    /// `{"id","target"}` with the camelCase type token; the reply is the
    /// labels-only move report. Rides the same domains function as the
    /// daemon route, so unlock, schema, collection-write and reprompt gates
    /// apply identically on mobile.
    pub async fn convert_cipher(&self, payload: String) -> Result<String, BaluardError> {
        let report = self.state.ciphers().convert_cipher(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(report)
    }

    /// Append a fill origin to a login cipher's URI list when absent
    /// (autofill "Autofill & save"). Returns true when the cipher changed.
    /// Refused for reprompt-protected and non-login entries.
    pub async fn autofill_add_uri(&self, id: String, uri: String) -> Result<bool, BaluardError> {
        Ok(self.state.ciphers().autofill_add_uri(&id, &uri).await?)
    }

    /// Delete a cipher by id.
    pub async fn delete_cipher(&self, id: String) -> Result<(), BaluardError> {
        self.state.ciphers().delete_cipher(&id).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Read the shared attachments-line status for the cleanup
    /// notice: whether this device still carries the tip it last
    /// accepted, whether the current tip was rewritten, and the
    /// verified compaction details when the genesis signature checks
    /// out. Works on a locked vault. Returns JSON
    /// `{tip, rewritten, foreign, rewrite_signed, compaction}`.
    pub async fn attach_status(&self) -> Result<String, BaluardError> {
        Ok(self.state.devices().attach_status("{}").await?)
    }

    /// Acknowledge the offered attachments-line tip after the cleanup
    /// notice, silencing it until the line is rewritten again. Refuses
    /// a stale accept when the line changed while reviewing.
    pub async fn attach_ack(&self, tip: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "tip": tip }).to_string();
        Ok(self.state.devices().attach_ack(&payload).await?)
    }

    /// Read the shared advisory message board status for the cleanup
    /// notice: whether this device still carries the tip it last
    /// accepted, whether the current tip was rewritten, and the
    /// verified compaction details when the genesis signature checks
    /// out. Works on a locked vault. Returns JSON
    /// `{tip, rewritten, foreign, rewrite_signed, compaction}`.
    pub async fn msg_board_status(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .msg_board_status("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Acknowledge the offered message board tip after the cleanup
    /// notice, silencing it until the board is rewritten again. Refuses
    /// a stale accept when the board changed while reviewing.
    pub async fn msg_board_ack(&self, tip: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "tip": tip }).to_string();
        self.state
            .devices()
            .msg_board_ack(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// The guided resolution for a pending line rewrite: pull the
    /// rewritten history, delete this device's stale local copies of
    /// the reclaimed envelopes, acknowledge the new tip, and release
    /// the write lock. Returns JSON `{discarded}`.
    pub async fn attach_resolve(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .attach_resolve("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Compact the vault's off-main attachments line, reclaiming
    /// encrypted files no entry references anymore. Refuses when any
    /// entry is unreadable on this device (shared vaults: owner/admin
    /// action) or when an upload is still syncing. Returns JSON
    /// `{reclaimed, reclaimed_bytes, kept}`.
    pub async fn attach_compact(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.devices().attach_compact(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Upload an attachment to a cipher.
    /// Payload: `{ cipher_id, filename, data_base64 }`.
    pub async fn attach_upload(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().attach_upload(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Download and decrypt an attachment from a cipher.
    /// Payload: `{ cipher_id, attachment_id }`.
    pub async fn attach_download(&self, payload: String) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().attach_download(&payload).await?)
    }

    /// Delete an attachment from a cipher.
    /// Payload: `{ cipher_id, attachment_id }`.
    pub async fn attach_delete(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().attach_delete(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Current TOTP code for a cipher (6 digits + seconds-until-rollover).
    /// The TOTP seed NEVER crosses the FFI boundary; only the derived code.
    pub async fn totp_code(&self, id: String) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().totp_code(&id).await?)
    }

    // ── Sync lifecycle events (Phase 5; plan §3.2/§3.5) ──────────────────
    // Mobile drives the coordinator via these events instead of a background
    // tokio loop. The daemon keeps its background_loop; both hit the same
    // Inner state machine (Phase 0 Task #2). The OS host (Kotlin
    // ProcessLifecycleOwner / iOS SceneDelegate) calls these from lifecycle
    // hooks; device_name is read from the registry/handle so the host doesn't
    // thread it through every lifecycle callback.

    async fn device_name(&self) -> String {
        self.state.device_name().await
    }

    /// This device's UUID — feeds the autosync coordinator (C5: engine
    /// identity is the id, never the display name).
    async fn device_id(&self) -> String {
        self.state.device_id().await
    }

    /// Pull immediately after unlock so other-device edits land first.
    pub async fn sync_on_unlock(&self) {
        let dn = self.device_id().await;
        self.state.autosync.on_unlock(dn).await;
    }

    /// Arm the 5s debounced push after a CRUD mutation (coalesces bursts).
    pub async fn sync_on_mutation(&self) {
        let dn = self.device_id().await;
        self.state.autosync.on_mutation(dn).await;
    }

    /// Mobile mirror of the daemon's post-action tail: fire it after every
    /// successful tracked mutation (see NUDGE_METHODS). Nudge-only — the
    /// privacy cover timer and the outbox live mirror stay desktop-only
    /// until their battery cost on a phone is measured. Redundant calls are
    /// safe: a nudge re-arms the same debounce.
    async fn nudge_after_tracked_mutation(&self) {
        let dn = self.device_id().await;
        self.state.autosync.on_mutation(dn).await;
    }

    /// Pull on app foreground (10-min guard collapses focus flicker).
    pub async fn sync_on_foreground(&self) {
        let dn = self.device_id().await;
        self.state.autosync.on_foreground(dn).await;
        // Restart the P2P endpoint torn down by the matching background
        // stop; a no-op while disabled or locked. A running endpoint gets
        // a roster/material refresh instead, healing a rotation-stale
        // supervisor (review N3).
        #[cfg(feature = "p2p")]
        {
            let sync = self.state.sync();
            if sync.p2p_status().await.running {
                sync.refresh_p2p_roster().await;
            } else {
                let _ = sync.p2p_resume().await;
            }
        }
    }

    /// FLUSH any pending debounce immediately on background (OS suspends the
    /// process within seconds; the 5s timer would be dropped).
    pub async fn sync_on_background(&self) {
        self.state.autosync.on_background().await;
        #[cfg(feature = "p2p")]
        self.state.p2p.stop().await;
    }

    /// P2P sync status JSON (ADR 0113); returns disabled when built without `p2p`.
    pub async fn p2p_status(&self) -> String {
        let st = self.state.sync().p2p_status().await;
        serde_json::to_string(&st).unwrap_or_else(|_| "{\"enabled\":false}".into())
    }

    /// Enable foreground P2P sync on mobile using the enrolled device signing key.
    pub async fn p2p_enable(&self) -> Result<String, BaluardError> {
        let st = self.state.sync().p2p_enable().await?;
        Ok(st.node_id.unwrap_or_default())
    }

    /// Disable P2P sync and stop the mobile endpoint.
    pub async fn p2p_disable(&self) {
        let _ = self.state.sync().p2p_disable().await;
    }

    /// Sync directly with an enrolled peer NodeId (ADR 0113).
    pub async fn p2p_sync(&self, peer_node_id: String) -> Result<String, BaluardError> {
        let res = self.state.sync().p2p_sync(&peer_node_id).await?;
        Ok(format!("{res:?}"))
    }

    /// User pull-to-refresh / "Sync now". Returns the pull report tag
    /// (pulled, up_to_date, kept_local, idle, paused, busy, skipped,
    /// offline, access_denied, error) plus a scrubbed human-readable
    /// cause on `error` and `skipped`, so the UI can toast what actually
    /// happened instead of a blanket failure.
    pub async fn sync_pull_now(&self) -> SyncPullOutcome {
        match self.state.sync().sync_pull_now().await {
            Ok(report) => SyncPullOutcome {
                tag: report.tag().to_string(),
                detail: report.detail().map(str::to_string),
            },
            Err(e) => SyncPullOutcome {
                tag: "error".to_string(),
                detail: Some(e.to_string()),
            },
        }
    }

    /// Manual full reconcile (the sync button): commit admitted dirty
    /// paths, pull, push. Unlike the pull-only probe it converges local
    /// pending content — the frozen-dot wedge — and honors the conflict
    /// pause. Same outcome shape as `sync_pull_now`.
    pub async fn sync_now(&self) -> SyncPullOutcome {
        match self.state.sync().sync_now().await {
            Ok(report) => SyncPullOutcome {
                tag: report.tag().to_string(),
                detail: report.detail().map(str::to_string),
            },
            Err(e) => SyncPullOutcome {
                tag: "error".to_string(),
                detail: Some(e.to_string()),
            },
        }
    }

    /// Activate the autosync coordinator when the vault has a remote. The
    /// KEK unlock landing skips the unlock-time sync tail because the
    /// memory-capped autofill process shares it, so the main app calls this
    /// after a biometric or security-key KEK unlock — the password unlock's
    /// tail performs the same activation.
    pub async fn activate_autosync_after_remote(&self) {
        self.state.sync().activate_autosync_after_remote().await;
    }

    /// Host-scheduled 30s probe while Offline + foregrounded (the one piece of
    /// background_loop mobile must reproduce).
    pub async fn sync_offline_tick(&self) {
        let dn = self.device_id().await;
        self.state.autosync.offline_tick(dn).await;
    }

    /// Coordinator status snapshot for the sync indicator.
    pub async fn sync_status(&self) -> MobileSyncStatus {
        let s = self.state.autosync.status().await;
        MobileSyncStatus {
            active: s.active,
            state: format!("{:?}", s.state).to_lowercase(),
            last_sync: s.last_sync,
            pending: s.pending,
        }
    }

    /// List cipher metadata for entries that have a TOTP seed (hub card).
    pub async fn list_totp_ciphers(&self) -> Result<Vec<MobileCipherMeta>, BaluardError> {
        let metas = self.state.ciphers().list_totp_meta().await?;
        Ok(metas.into_iter().map(MobileCipherMeta::from).collect())
    }

    /// List archived cipher metadata (Archive view).
    pub async fn list_archived_ciphers(&self) -> Result<Vec<MobileCipherMeta>, BaluardError> {
        let metas = self.state.ciphers().list_archived_meta().await?;
        Ok(metas.into_iter().map(MobileCipherMeta::from).collect())
    }

    /// List trashed cipher metadata (Trash view).
    pub async fn list_trash_ciphers(&self) -> Result<Vec<MobileCipherMeta>, BaluardError> {
        let metas = self.state.ciphers().list_trash_meta().await?;
        Ok(metas.into_iter().map(MobileCipherMeta::from).collect())
    }

    /// Generate an SSH keypair. `keyType`: "mldsa44-ed25519" (post-quantum,
    /// default) | "ed25519" | "ecdsa256".
    /// Returns JSON {public_key, fingerprint, private_key}; formatted OpenSSH
    /// strings only, matching the desktop generator (RSA removed, L7).
    pub async fn ssh_generate_key(&self, key_type: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "type": key_type }).to_string();
        Ok(self.state.devices().ssh_generate_key(&payload).await?)
    }

    /// Fetch a favicon for a login's domain. Payload is the URI or bare
    /// domain; the runtime self-gates on the fetch_favicons setting (returns
    /// "" when disabled or on failure). Returns JSON {data, mime} or "".
    pub async fn fetch_favicon(&self, payload: String) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().fetch_favicon(&payload).await?)
    }

    /// Batch site-icon backfill for imported/legacy entries (desktop
    /// favicon.backfill_start parity). Returns the initial status JSON;
    /// errors when the setting is off or a job already runs.
    pub async fn favicon_backfill_start(&self) -> Result<String, BaluardError> {
        Ok(baluard_runtime::icon_backfill::start(&self.state).await?)
    }

    /// Backfill progress snapshot; same JSON shape start() returns.
    pub fn favicon_backfill_status(&self) -> String {
        baluard_runtime::icon_backfill::status(&self.state)
    }

    /// Vault diagnostics snapshot: verdict, sync state, git position,
    /// counts, and the shareable report text. Same JSON the desktop's
    /// sync.diagnostics route returns.
    pub async fn vault_diagnostics(&self) -> Result<String, BaluardError> {
        let snap = baluard_runtime::diagnostics::snapshot(&self.state).await?;
        serde_json::to_string(&snap).map_err(|e| BaluardError::Vault {
            detail: format!("diagnostics JSON: {e}"),
        })
    }

    /// Stop a running backfill; counts keep what completed before the stop.
    pub fn favicon_backfill_cancel(&self) {
        baluard_runtime::icon_backfill::cancel(&self.state)
    }

    /// Archive a cipher: hide from the main list, search, and suggestions.
    pub async fn archive_cipher(&self, id: String) -> Result<(), BaluardError> {
        self.state.ciphers().archive_cipher(&id).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Unarchive a cipher: return it to the main list.
    pub async fn unarchive_cipher(&self, id: String) -> Result<(), BaluardError> {
        self.state.ciphers().unarchive_cipher(&id).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Restore a cipher from trash back to the active vault.
    pub async fn restore_cipher(&self, id: String) -> Result<(), BaluardError> {
        self.state.ciphers().restore_cipher(&id).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Check if coordinator state has a pending conflict and return masked details JSON.
    pub async fn get_pending_conflict_details(&self) -> Result<String, BaluardError> {
        if self.state.autosync.pending_conflict_count().await == 0 {
            let body = serde_json::json!({ "pending": false, "count": 0 });
            Ok(body.to_string())
        } else {
            match self.state.sync().conflict_decrypt_and_merge().await {
                Ok(body) => Ok(body),
                Err(e) => {
                    // Escape hatch: a structural error must never wedge the
                    // vault invisibly — the mobile caller swallows this
                    // error and no panel would ever render. Record the raw
                    // detail (uuids stripped) and answer a generic raw-blob
                    // DTO; the verdict path reads blobs straight from the
                    // recorded oids and does not depend on the failed step.
                    let detail = baluard_runtime::diagnostics::strip_uuids(&e.to_string());
                    self.state
                        .autosync
                        .record_raw_error(format!("conflict details failed: {detail}"))
                        .await;
                    let count = self.state.autosync.pending_conflict_count().await;
                    // Best-effort file rows from the pending state itself
                    // (no blob reads): the panel's advanced view still shows
                    // WHAT is stuck; side flags stay absent (unknown).
                    let files: Vec<serde_json::Value> = self
                        .state
                        .autosync
                        .peek_pending_conflict()
                        .await
                        .map(|p| {
                            p.files
                                .iter()
                                .map(|f| {
                                    serde_json::json!({
                                        "path": f,
                                        "kind": if baluard_runtime::domains::sync::is_cipher_path(f) {
                                            "entry"
                                        } else {
                                            "vault_file"
                                        },
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    Ok(serde_json::json!({
                        "pending": true,
                        "reason": "unknown",
                        "cross_epoch": true,
                        "unreachable_side": "unknown",
                        "detail": detail,
                        "count": count,
                        "files": files,
                    })
                    .to_string())
                }
            }
        }
    }

    /// Resolve a pending conflict by cloning the remote entry with a new UUID (keep both).
    pub async fn resolve_conflict_keep_both(&self) -> Result<String, BaluardError> {
        let __out = self.state.sync().conflict_resolve_keep_both().await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Apply a conflict verdict: "keep_local" | "keep_remote" | "keep_both".
    /// keep_local/keep_remote are raw-blob picks (cross-epoch safe, no decrypt);
    /// keep_both decrypts + clones the remote side under a new UUID. Returns
    /// JSON `{resolved, remaining}`.
    pub async fn resolve_conflict(&self, verdict: String) -> Result<String, BaluardError> {
        let __out = self.state.sync().conflict_resolve_verdict(&verdict).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Whether the vault should auto-lock NOW (idle >= the vault's
    /// `vault_timeout` policy). Side-effect free; the host calls `lock()` on
    /// true. Foreground-lifecycle driven on mobile (no background walker).
    pub async fn should_auto_lock(&self) -> bool {
        self.state.should_auto_lock().await
    }

    /// Deterministic vault UUID (derived from the KDF salt, stable across
    /// renames + git sync). Scopes platform keychain entries (e.g. the
    /// biometric-gated KEK) per vault.
    pub async fn vault_id(&self) -> Result<String, BaluardError> {
        Ok(self.state.vault_id_str().await?)
    }

    // ── Folders & Tags ────────────────────────────────────────────────────

    /// List all folders as a JSON array string.
    pub async fn list_folders(&self) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().list_folders().await?)
    }

    /// Create a new folder (JSON payload `{"name": "..."}`).
    pub async fn create_folder(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().create_folder(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Rename an existing folder (JSON payload `{"id": "...", "name": "..."}`).
    pub async fn rename_folder(&self, payload: String) -> Result<(), BaluardError> {
        self.state.ciphers().rename_folder(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Delete a folder by id (unassigns ciphers first).
    pub async fn delete_folder(&self, id: String) -> Result<(), BaluardError> {
        self.state.ciphers().delete_folder(&id).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// List all tags as a JSON array string.
    pub async fn list_tags(&self) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().list_tags().await?)
    }

    /// Create a new tag by name.
    pub async fn create_tag(&self, name: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().create_tag(&name).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Delete a tag by name.
    pub async fn delete_tag(&self, name: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().delete_tag(&name).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    // ── Vault Settings ───────────────────────────────────────────────────

    /// Get current vault settings as JSON string.
    pub async fn get_settings(&self) -> Result<String, BaluardError> {
        Ok(self.state.settings_get().await?)
    }

    /// Update vault settings from JSON string.
    pub async fn set_settings(&self, payload: String) -> Result<(), BaluardError> {
        Ok(self.state.settings_set(&payload).await?)
    }

    // ── Generator History ─────────────────────────────────────────────────

    /// Record a generated password into encrypted generator history.
    pub async fn generator_history_add(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self.state.ciphers().generator_history_add(&payload).await?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// List generator history entries as JSON string.
    pub async fn generator_history_list(&self) -> Result<String, BaluardError> {
        Ok(self.state.ciphers().generator_history_list().await?)
    }

    /// Clear all generator history entries.
    pub async fn generator_history_clear(&self) -> Result<(), BaluardError> {
        self.state.ciphers().generator_history_clear().await?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    // ---- Sharing surfaces (§4.8-6). Thin delegation to the same
    // VaultState wrappers the desktop daemon routes through, so the JSON
    // payload contracts have ONE authoritative parser (baluard-runtime
    // state.rs). Mobile never re-implements validation.

    /// List shared collections as JSON. Role-aware: managing devices get
    /// every collection with its grant table; members get only the rows
    /// they can open (grant-wrapped names), no grants key.
    pub async fn collections_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .collections_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Assign an entry to a shared collection (None unassigns). Same grant
    /// and rank gates as the daemon's cipher.set_collection route.
    pub async fn set_collection(
        &self,
        cipher_id: String,
        collection_id: Option<String>,
    ) -> Result<(), BaluardError> {
        let mut obj = serde_json::Map::new();
        obj.insert("cipher_id".into(), serde_json::Value::String(cipher_id));
        obj.insert(
            "collection_id".into(),
            collection_id
                .map(serde_json::Value::String)
                .unwrap_or(serde_json::Value::Null),
        );
        let payload = serde_json::Value::Object(obj).to_string();
        self.state
            .spaces()
            .cipher_set_collection(&payload)
            .await
            .map(|_| ())
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Ask for access to a collection (request-access JIT). Payload:
    /// `{collection_id, access: "read"|"write", note?}`. Returns
    /// `{request_id}`.
    pub async fn collection_request_access(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_request_access(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// The caller's own pending asks: `{requests: [{id, collection_id,
    /// access, created_at}]}`.
    pub async fn collection_requests_mine(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .collection_requests_mine()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Withdraw one of the caller's pending asks. Payload:
    /// `{request_id}`.
    pub async fn collection_requests_withdraw(
        &self,
        payload: String,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_requests_withdraw(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Admin access-request inbox: `{requests: [...], malformed}`.
    pub async fn collection_requests_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .collection_requests_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Admin approve. Payload: `{request_id, requester_member_id,
    /// access, expires_at?}`. Returns the grant summary.
    pub async fn collection_requests_approve(
        &self,
        payload: String,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_requests_approve(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Admin deny. Payload: `{request_id, requester_member_id}`.
    pub async fn collection_requests_deny(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_requests_deny(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Optional plaintext catalog (admin-curated collection names):
    /// `{catalog: [{collection_id, name}]}`.
    pub async fn collection_catalog_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .collection_catalog_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    // ── Admin surfaces (§4.8-7): same runtime wrappers the desktop
    // daemon routes through; the daemon layer stays the only validator.

    /// People list. `{members: [{id, display_name, role, trust, reset,
    /// removed, identity_rotated_at, is_self}], your_role}`.
    pub async fn members_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .members_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Mint a one-time invite code. Payload: `{role: "viewer"|"editor"
    /// |"admin", transport_username?}` (role parsing fails closed).
    /// Returns `{code, seat_granted, seat_error}`.
    pub async fn member_invite(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .members_invite(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Queued join introductions (S1a join queue).
    /// `{requests: [{req_id, invite_id, device_id, display_name,
    /// secret_ok}], malformed}`.
    pub async fn join_requests_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .requests_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Stage an out-of-band introduction code into the join queue. The
    /// admin received the code from the joiner (chat, email); this is
    /// the consuming step that makes the request approvable. Payload:
    /// `{intro_code}`; returns `{req_id}`.
    pub async fn join_requests_stage(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .requests_stage(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Approve a queued join. Payload: `{req_id}`. Runs the standard
    /// verification path; consumed only on success.
    pub async fn join_requests_approve(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .requests_approve(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Deny a queued join. Payload: `{req_id}`.
    pub async fn join_requests_deny(&self, payload: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .requests_deny(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Pending standalone browser access requests from `refs/notes/baluard-msgs` (ADR 0119).
    /// Returns `{can_approve, requests: [{req_id, epoch, expires_in_secs}]}`.
    pub async fn standalone_requests(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .standalone_requests("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Approve a pending standalone browser access request using the 8-char code
    /// and master password (ADR 0119). Returns `{approved: true, req_id}`.
    pub async fn approve_standalone(
        &self,
        code: String,
        password: String,
    ) -> Result<String, BaluardError> {
        use zeroize::{Zeroize, Zeroizing};
        let code = Zeroizing::new(code);
        let password = Zeroizing::new(password);
        let vault_key = self.state.vault_path.to_string_lossy().into_owned();
        let permit = match baluard_runtime::rate_limit::global().claim_attempt(&vault_key) {
            baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
            baluard_runtime::rate_limit::ClaimResult::InFlight => {
                return Err(BaluardError::Vault {
                    detail: "Another verification attempt is already in progress. Please wait."
                        .into(),
                });
            }
            baluard_runtime::rate_limit::ClaimResult::Backoff(d)
            | baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
                return Err(BaluardError::Vault {
                    detail: format!(
                        "Too many failed attempts. Wait {}s before retrying.",
                        d.as_secs()
                    ),
                });
            }
        };
        let mut payload = serde_json::json!({
            "code": &*code,
            "password": &*password,
        })
        .to_string();
        let res = self.state.devices().approve_standalone(&payload).await;
        payload.zeroize();
        match res {
            Ok(json) => {
                permit.commit_success();
                self.nudge_after_tracked_mutation().await;
                Ok(json)
            }
            Err(e) => {
                if e == "master password incorrect" {
                    permit.commit_failure();
                    Err(BaluardError::WrongPassword)
                } else {
                    permit.commit_neutral();
                    Err(BaluardError::Vault { detail: e })
                }
            }
        }
    }

    /// Deny a pending standalone browser access request (ADR 0119).
    /// Returns `{denied: true, req_id}`.
    pub async fn deny_standalone(
        &self,
        req_id: String,
        epoch: u64,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({
            "req_id": req_id,
            "epoch": epoch,
        })
        .to_string();
        let __out = self
            .state
            .devices()
            .deny_standalone(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// List pending persistent device enrollment requests (ADR 0120).
    pub async fn enroll_requests(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .enroll_requests("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Approve a pending persistent device enrollment request (ADR 0120).
    pub async fn approve_enroll(
        &self,
        code: String,
        password: String,
    ) -> Result<String, BaluardError> {
        use zeroize::{Zeroize, Zeroizing};
        let code = Zeroizing::new(code);
        let password = Zeroizing::new(password);
        let vault_key = self.state.vault_path.to_string_lossy().into_owned();
        let permit = match baluard_runtime::rate_limit::global().claim_attempt(&vault_key) {
            baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
            baluard_runtime::rate_limit::ClaimResult::InFlight => {
                return Err(BaluardError::Vault {
                    detail: "Another verification attempt is already in progress. Please wait."
                        .into(),
                });
            }
            baluard_runtime::rate_limit::ClaimResult::Backoff(d)
            | baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
                return Err(BaluardError::Vault {
                    detail: format!(
                        "Too many failed attempts. Wait {}s before retrying.",
                        d.as_secs()
                    ),
                });
            }
        };
        let mut payload = serde_json::json!({
            "code": &*code,
            "password": &*password,
        })
        .to_string();
        let res = self.state.devices().approve_enroll(&payload).await;
        payload.zeroize();
        match res {
            Ok(json) => {
                permit.commit_success();
                Ok(json)
            }
            Err(e) => {
                if e == "master password incorrect" {
                    permit.commit_failure();
                    Err(BaluardError::WrongPassword)
                } else {
                    permit.commit_neutral();
                    Err(BaluardError::Vault { detail: e })
                }
            }
        }
    }

    /// Deny a pending persistent device enrollment request (ADR 0120).
    pub async fn deny_enroll(&self, req_id: String, epoch: u64) -> Result<String, BaluardError> {
        let payload = serde_json::json!({
            "req_id": req_id,
            "epoch": epoch,
        })
        .to_string();
        let __out = self
            .state
            .devices()
            .deny_enroll(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Begin a remote device enrollment request from an un-enrolled device (ADR 0120).
    pub async fn begin_remote_enroll(
        &self,
        password: String,
        device_name: String,
    ) -> Result<String, BaluardError> {
        use zeroize::{Zeroize, Zeroizing};
        let password = Zeroizing::new(password);
        let vault_key = self.state.vault_path.to_string_lossy().into_owned();
        let permit = match baluard_runtime::rate_limit::global().claim_attempt(&vault_key) {
            baluard_runtime::rate_limit::ClaimResult::Allowed(p) => p,
            baluard_runtime::rate_limit::ClaimResult::InFlight => {
                return Err(BaluardError::Vault {
                    detail: "Another verification attempt is already in progress. Please wait."
                        .into(),
                });
            }
            baluard_runtime::rate_limit::ClaimResult::Backoff(d)
            | baluard_runtime::rate_limit::ClaimResult::LockedOut(d) => {
                return Err(BaluardError::Vault {
                    detail: format!(
                        "Too many failed attempts. Wait {}s before retrying.",
                        d.as_secs()
                    ),
                });
            }
        };
        let mut payload = serde_json::json!({
            "password": &*password,
            "device_name": device_name,
        })
        .to_string();
        let res = self.state.devices().begin_remote_enroll(&payload).await;
        payload.zeroize();
        match res {
            Ok(json) => {
                permit.commit_success();
                self.nudge_after_tracked_mutation().await;
                Ok(json)
            }
            Err(e) => {
                if e == "master password incorrect" {
                    permit.commit_failure();
                    Err(BaluardError::WrongPassword)
                } else {
                    permit.commit_neutral();
                    Err(BaluardError::Vault { detail: e })
                }
            }
        }
    }

    /// Poll for remote device enrollment completion (ADR 0120).
    pub async fn poll_remote_enroll(&self) -> Result<String, BaluardError> {
        self.state
            .devices()
            .poll_remote_enroll("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Cancel an in-flight remote device enrollment request (ADR 0120).
    pub async fn cancel_remote_enroll(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .devices()
            .cancel_remote_enroll("{}")
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Grant collection access. Payload: `{id, member_id, access:
    /// "read"|"write"|"manage", expires_at?}` (expires_at is an absolute
    /// epoch second; absent = never).
    pub async fn collection_grant(&self, payload: String) -> Result<String, BaluardError> {
        let v: serde_json::Value =
            serde_json::from_str(&payload).map_err(|e| BaluardError::Vault {
                detail: e.to_string(),
            })?;
        let id = v["id"].as_str().ok_or_else(|| BaluardError::Vault {
            detail: "missing id".into(),
        })?;
        let __out = self
            .state
            .spaces()
            .collection_grant(id, &v)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Revoke a member's collection access. Payload: `{id, member_id}`.
    pub async fn collection_revoke(&self, payload: String) -> Result<String, BaluardError> {
        let v: serde_json::Value =
            serde_json::from_str(&payload).map_err(|e| BaluardError::Vault {
                detail: e.to_string(),
            })?;
        let id = v["id"].as_str().ok_or_else(|| BaluardError::Vault {
            detail: "missing id".into(),
        })?;
        let __out = self
            .state
            .spaces()
            .collection_revoke(id, &v)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// This device's member role ("owner"|"admin"|"editor"|"viewer").
    /// Role-gated UI gates on this, never on is_admin_device: on a
    /// flipped Space an admin holds no Root Key by design.
    pub async fn my_role(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .my_role()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    pub async fn is_admin_device(&self) -> Result<bool, BaluardError> {
        self.state
            .spaces()
            .is_admin_device()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Space policy knobs (§6.5). Returns the JSON the runtime wrapper
    /// emits: {space_invite_authority, allow_viewer_export, guest_enabled}.
    pub async fn space_settings_get(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .space_settings_get()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Set Space policy knobs (partial, admin-gated). Typed args so the
    /// app never hand-builds JSON; the bridge constructs the payload.
    /// Set Space policy knobs (partial). Present-fields-only: the
    /// runtime parser treats a present-null key as a mistyped value, so
    /// None args must stay absent. The typed-args rule (D53) makes the
    /// width deliberate.
    #[allow(clippy::too_many_arguments)]
    pub async fn space_settings_set(
        &self,
        invite_authority: Option<String>,
        allow_viewer_export: Option<bool>,
        guest_enabled: Option<bool>,
        trash_policy: Option<String>,
        join_approval: Option<String>,
        quorum_admin_ops: Option<u64>,
        collection_create_authority: Option<String>,
    ) -> Result<(), BaluardError> {
        // Present fields only: the runtime parser treats a present-null
        // key as a mistyped value, so None args must stay absent.
        let mut map = serde_json::Map::new();
        if let Some(ia) = invite_authority {
            map.insert("space_invite_authority".into(), ia.into());
        }
        if let Some(ave) = allow_viewer_export {
            map.insert("allow_viewer_export".into(), ave.into());
        }
        if let Some(ge) = guest_enabled {
            map.insert("guest_enabled".into(), ge.into());
        }
        if let Some(tp) = trash_policy {
            map.insert("trash_policy".into(), tp.into());
        }
        if let Some(ja) = join_approval {
            map.insert("join_approval".into(), ja.into());
        }
        if let Some(q) = quorum_admin_ops {
            map.insert("quorum_admin_ops".into(), q.into());
        }
        if let Some(cca) = collection_create_authority {
            map.insert("collection_create_authority".into(), cca.into());
        }
        let payload = serde_json::Value::Object(map);
        self.state
            .spaces()
            .space_settings_set(&payload.to_string())
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Readiness counts for the Team-shape flip (S3-7b): {prepared,
    /// wrapped, missing_wrap_pubkey, pending_wrap, flipped}.
    pub async fn space_status(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .space_status()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Pending sensitive-op asks (§6.5 quorum_admin_ops): {pending:
    /// [{kind, params_digest, initiated_by, initiated_at, required,
    /// approvals}]}. Read-only, unlocked-gated.
    pub async fn approvals_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .approvals_pending()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Published advisory org policies (S4-6): {policies: {knob:
    /// value}} — empty object when nothing is published. Read-only,
    /// unlocked-gated; member surfaces render the hints.
    pub async fn policies_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .policies_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Mint or refresh the shared-space key wraps for every live
    /// member (S3-7a). Run before flipping; the report lists members
    /// that still need to sign in with a current app version.
    pub async fn space_prepare(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .space_prepare()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Flip the vault to team shape (S3-7b, one-way). Afterwards
    /// members keep access only to entries shared with them, starting
    /// from their next unlock. Admin-gated at the core layer.
    pub async fn space_flip(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .space_flip()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Convert a personal vault into a Family Space (admin-gated).
    pub async fn space_convert_family(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .space_convert_family()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Needs-attention notices (S1b-4). refresh_transport triggers the
    /// optional best-effort forge seat check; the phone passes false.
    pub async fn notices_list(&self, refresh_transport: bool) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "refresh_transport": refresh_transport });
        self.state
            .spaces()
            .notices_list(&payload.to_string())
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// This device's local share-event log (S1b-1), in chronological
    /// order (oldest first, per the core contract; the client reverses
    /// for display). The wrapper clamps the limit (max 500).
    pub async fn activity_events(&self, limit: u64) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "limit": limit });
        self.state
            .spaces()
            .activity_events(&payload.to_string())
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// This device's local refusal log lines (S1b-1). The wrapper
    /// clamps the limit (max 200).
    pub async fn activity_refusals(&self, limit: u64) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "limit": limit });
        self.state
            .spaces()
            .activity_refusals(&payload.to_string())
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Mint a collection (admin-gated core). Returns `{id}`.
    pub async fn collection_create(&self, name: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_create(&name)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Rename a collection (admin-gated core). Returns `{ok: true}`.
    pub async fn collection_rename(
        &self,
        id: String,
        name: String,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_rename(&id, &name)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Delete a collection (admin-gated core; grants die with it,
    /// entries are preserved). Returns `{ok: true}`.
    pub async fn collection_delete(&self, id: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .collection_delete(&id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Publish the request catalog (admin-gated): the entries requesters
    /// may ask for by name. An empty list clears the catalog (opt-out).
    /// Returns `{published: true}`.
    pub async fn collection_catalog_set(
        &self,
        entries: Vec<MobileCatalogInput>,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({
            "entries": entries.iter().map(|e| serde_json::json!({
                "collection_id": e.collection_id,
                "name": e.name,
            })).collect::<Vec<_>>(),
        })
        .to_string();
        let __out = self
            .state
            .spaces()
            .collection_catalog_set(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Reset a member: their identity is tombstoned and a successor row
    /// is minted; the member re-joins with the returned one-time code.
    /// Returns `{successor_id, reset_code}`.
    pub async fn member_reset(&self, member_id: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "member_id": member_id }).to_string();
        let __out = self
            .state
            .spaces()
            .members_reset(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Stolen-device journey in one op: reset with a replacement invite
    /// carrying the member's grants, optionally revoke-and-rekey their
    /// devices, and rotate the collections they could open. The invite
    /// code returns exactly once. Returns the report JSON
    /// `{successor, invite_code, collections_rotated, rotation_failed, revoke_error, kit_present, vault_id}`.
    pub async fn member_replace_device(
        &self,
        member_id: String,
        revoke_device: bool,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "member_id": member_id, "revoke_device": revoke_device })
            .to_string();
        let __out = self
            .state
            .devices()
            .members_replace_device(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Transfer ownership to a member (owner-only; core-gated). The
    /// caller is demoted to Admin. Returns `{}`.
    pub async fn member_transfer(&self, member_id: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "member_id": member_id }).to_string();
        let __out = self
            .state
            .spaces()
            .members_transfer(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// §13: claim ownership when the Owner cannot act (admin-only;
    /// quorum-gated, the ask binds both member ids). `member_id` is the
    /// claimant's member id — the co-approver repeats the same ask.
    /// Returns `{}`.
    pub async fn member_claim(&self, member_id: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "member_id": member_id }).to_string();
        let __out = self
            .state
            .spaces()
            .members_claim(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Remove members and rotate the root key so their key material is
    /// dead. Provider seats are struck first; a strike failure refuses
    /// the removal unless `offline_override` is explicit. Returns
    /// `{removed, new_epoch, seats_struck, unstruck_seats}`.
    pub async fn member_remove(
        &self,
        member_ids: Vec<String>,
        offline_override: bool,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({
            "member_ids": member_ids,
            "offline_override": offline_override,
        })
        .to_string();
        let __out = self
            .state
            .spaces()
            .members_remove(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Family-spaces §6: file this device's departure request. Refuses
    /// the Owner row (transfer first); idempotent on re-file.
    pub async fn member_leave_file(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .members_leave_file()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Pending departures for the admin surfaces (manage-gated).
    /// Returns `{pending: [{member_id, display_name, role, requested_at}]}`.
    pub async fn member_leave_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .members_leave_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Execute an approved departure: strike + tombstone "left" + Root
    /// Key rotation + collection-key rotation for everything the leaver
    /// could open + a kit re-issue whose new phrase returns exactly
    /// once (`new_kit_phrase`). Refuses while the leaver owns the repo.
    pub async fn member_leave_approve(
        &self,
        member_id: String,
        offline_override: bool,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({
            "member_id": member_id,
            "offline_override": offline_override,
        })
        .to_string();
        let __out = self
            .state
            .spaces()
            .members_leave_approve(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Change a member's role (admin surface). Keywraps follow the
    /// role core-side; admin rank demands a verified contact on the
    /// member and refuses minors. Returns the change JSON.
    pub async fn member_set_role(
        &self,
        member_id: String,
        role: String,
    ) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "member_id": member_id, "role": role }).to_string();
        let __out = self
            .state
            .spaces()
            .member_set_role(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    // ── Passkey provider ceremonies (ADR 0095 section 8) ──
    //
    // Pending credentials stay Rust-side behind ceremony ids (SEC-1); the
    // attestation/assertion responses are PublicKeyCredential.toJSON()-shaped
    // JSON handed straight to the calling platform.

    /// Run a provider registration ceremony. `request_json` is the RP's
    /// create options; `client_data_json` (base64url of the caller-built
    /// JSON) comes from privileged browser callers — the signature covers its
    /// SHA-256 and the response carries it verbatim. Returns
    /// `{ ceremony_id, attestation_response, rp_id, credential_id,
    /// user_name }`; file the credential with passkeyStoreRegistered.
    pub async fn passkey_provider_register(
        &self,
        request_json: String,
        origin: String,
        client_data_json: Option<String>,
        client_data_hash: Option<String>,
        user_verified: bool,
    ) -> Result<String, BaluardError> {
        self.state
            .ciphers()
            .passkey_provider_register(
                &request_json,
                &origin,
                client_data_json.as_deref(),
                client_data_hash.as_deref(),
                user_verified,
            )
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Run a provider assertion ceremony for one selected credential.
    /// Returns `{ ceremony_id, assertion_response, new_counter }`.
    pub async fn passkey_provider_assert(
        &self,
        request_json: String,
        origin: String,
        credential_id: String,
        client_data_json: Option<String>,
        client_data_hash: Option<String>,
        user_verified: bool,
    ) -> Result<String, BaluardError> {
        self.state
            .ciphers()
            .passkey_provider_assert(
                &request_json,
                &origin,
                &credential_id,
                client_data_json.as_deref(),
                client_data_hash.as_deref(),
                user_verified,
            )
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// File a pending provider registration into the vault: an existing
    /// Login's id, or `new_login` JSON `{name, username?}` for a fresh entry.
    pub async fn passkey_store_registered(
        &self,
        ceremony_id: String,
        cipher_id: Option<String>,
        new_login: Option<String>,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .ciphers()
            .passkey_store_registered(&ceremony_id, cipher_id.as_deref(), new_login.as_deref())
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Consume a pending provider assertion (records a nonzero counter;
    /// synced-model counters stay zero).
    pub async fn passkey_consume_assertion(
        &self,
        ceremony_id: String,
    ) -> Result<String, BaluardError> {
        self.state
            .ciphers()
            .passkey_consume_assertion(&ceremony_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Address book for the Level 2 contact check: rows carry the
    /// verification code both sides compare out-of-band.
    pub async fn contacts_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .contacts_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// This device's signed contact card plus its verification code.
    /// The code is what the Level 2 check compares.
    pub async fn my_contact_card(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .my_contact_card()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Import an out-of-band contact card code (lands at Channel until
    /// the code check).
    pub async fn contact_import_card(&self, card: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "card": card }).to_string();
        let __out = self
            .state
            .spaces()
            .contacts_import_card(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Record the Level 2 check: the codes matched, so the contact is
    /// trusted for admin-rank gates.
    pub async fn contact_mark_verified(&self, pubkey: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "identity_signing_pubkey": pubkey }).to_string();
        let __out = self
            .state
            .spaces()
            .contacts_mark_verified(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Remove a contact from the address book.
    pub async fn contact_remove(&self, pubkey: String) -> Result<String, BaluardError> {
        let payload = serde_json::json!({ "identity_signing_pubkey": pubkey }).to_string();
        let __out = self
            .state
            .spaces()
            .contacts_remove(&payload)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Mirror one entry into a per-recipient outbox folder.
    pub async fn outbox_publish(
        &self,
        outbox_path: String,
        cipher_id: String,
        contact_pubkey: String,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .outbox_publish(&outbox_path, &cipher_id, &contact_pubkey)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Remove one mirrored entry from an outbox folder.
    pub async fn outbox_unpublish(
        &self,
        outbox_path: String,
        cipher_id: String,
    ) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .outbox_unpublish(&outbox_path, &cipher_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Revoke an outbox folder and forget its owner record.
    pub async fn outbox_revoke(&self, outbox_path: String) -> Result<(), BaluardError> {
        self.state
            .spaces()
            .outbox_revoke(&outbox_path)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// List owner-side outboxes (symmetric content keys are stripped).
    pub async fn outbox_list(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .outbox_list()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Link a received outbox folder for view-only access (key stripped).
    pub async fn outbox_link(&self, outbox_path: String) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .outbox_link(&outbox_path)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// List linked received outbox folders (keys stripped).
    pub async fn outbox_links(&self) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .outbox_links()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// Forget a linked received outbox folder without touching files.
    pub async fn outbox_forget(&self, outbox_id: String) -> Result<(), BaluardError> {
        self.state
            .spaces()
            .outbox_forget(&outbox_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(())
    }

    /// Read one entry from a linked outbox folder (view-only).
    pub async fn outbox_read(
        &self,
        outbox_id: String,
        cipher_id: String,
    ) -> Result<String, BaluardError> {
        self.state
            .spaces()
            .outbox_read(&outbox_id, &cipher_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })
    }

    /// List entry summaries inside a linked outbox folder (secret fields omitted).
    pub async fn outbox_entries(&self, outbox_id: String) -> Result<String, BaluardError> {
        let raw = self
            .state
            .spaces()
            .outbox_entries(&outbox_id)
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).map_err(|e| BaluardError::Vault {
                detail: format!("{e}"),
            })?;
        let summaries: Vec<serde_json::Value> = parsed
            .into_iter()
            .map(|row| {
                let name = row["item"]["name"]
                    .as_str()
                    .or_else(|| row["item"]["kind"]["data"]["name"].as_str())
                    .unwrap_or("")
                    .to_string();
                serde_json::json!({
                    "cipher_id": row["cipher_id"],
                    "sender_name": row["sender_name"],
                    "updated_at": row["updated_at"],
                    "name": name,
                })
            })
            .collect();
        serde_json::to_string(&summaries).map_err(|e| BaluardError::Vault {
            detail: format!("{e}"),
        })
    }

    /// Re-mirror all dirty outboxes against current vault entries.
    pub async fn outbox_resync(&self) -> Result<String, BaluardError> {
        let __out = self
            .state
            .spaces()
            .outbox_resync()
            .await
            .map_err(|e| BaluardError::Vault { detail: e })?;
        self.nudge_after_tracked_mutation().await;
        Ok(__out)
    }

    /// Join a shared space (member side of the join ceremony). The vault
    /// must already be cloned locally (see `clone_vault_start`). Payload
    /// fields: `code` (the invite code), `password` (the joiner's chosen
    /// master password, >= 8 chars), `device_name`. Returns
    /// `{intro_code}` — an out-of-band code the admin consumes to
    /// approve. The password seeds the joiner's local unlock material;
    /// it is zeroized after the introduction is written.
    pub async fn join_introduce(
        &self,
        code: String,
        password: String,
        device_name: String,
        email: Option<String>,
    ) -> Result<String, BaluardError> {
        let pw = zeroize::Zeroizing::new(password);
        if device_name.contains(['\n', '\r']) {
            return Err(BaluardError::Vault {
                detail: "device name must not contain newlines".into(),
            });
        }
        let intro_code = baluard_core::vault::members::create_introduction_with_email(
            &self.state.vault_path,
            &code,
            &pw,
            &device_name,
            email.as_deref(),
        )
        .map_err(|e| BaluardError::Vault {
            detail: e.to_string(),
        })?;
        self.nudge_after_tracked_mutation().await;
        Ok(serde_json::json!({ "intro_code": intro_code }).to_string())
    }

    /// Poll the join status: `{introduced, approved}`. While introduced
    /// but not approved and the vault is locked, this best-effort pulls
    /// (the joiner has no signing seat yet — pull is fetch + verify +
    /// checkout, which needs no keys), so the admin's approval arrives
    /// without a manual sync.
    pub async fn join_poll(&self) -> Result<String, BaluardError> {
        let outcome = self.state.sync().join_poll().await?;
        Ok(serde_json::json!({
            "introduced": outcome.introduced,
            "approved": outcome.approved
        })
        .to_string())
    }
}

/// Open an existing local vault directory (must already be initialized on
/// disk via the desktop daemon or `create_vault`). Does NOT unlock — call
/// [`MobileVault::unlock`] next. Idempotent: re-opening returns a fresh handle
/// over the same path.
#[uniffi::export(async_runtime = "tokio")]
pub async fn open_vault(path: String) -> Result<std::sync::Arc<MobileVault>, BaluardError> {
    let state = std::sync::Arc::new(baluard_runtime::VaultState::new(std::path::PathBuf::from(
        path,
    )));
    state.open().await?;
    Ok(std::sync::Arc::new(MobileVault { state }))
}

/// Session for the ADR 0120 remote-enroll requester on an un-enrolled
/// clone. Unlike [`open_vault`], this skips the full open: a fresh clone
/// carries no local device identity, so `find_device_id` fails whenever
/// the roster already holds two or more keywrap files, and open only
/// becomes possible after the approver ships the keywrap.
/// `begin_remote_enroll` and `poll_remote_enroll` work on the path
/// alone; poll lands the session via `finish_unlock` on approval.
#[uniffi::export(async_runtime = "tokio")]
pub async fn open_vault_for_remote_enroll(
    path: String,
) -> Result<std::sync::Arc<MobileVault>, BaluardError> {
    Ok(std::sync::Arc::new(MobileVault {
        state: std::sync::Arc::new(baluard_runtime::VaultState::new(std::path::PathBuf::from(
            path,
        ))),
    }))
}

/// Initialize a brand-new vault on disk with MobileLow KDF profile.
#[uniffi::export(async_runtime = "tokio")]
pub async fn create_vault(
    path: String,
    master_password: String,
    device_name: String,
) -> Result<std::sync::Arc<MobileVault>, BaluardError> {
    if device_name.contains(['\n', '\r']) {
        return Err(BaluardError::InvalidInput {
            detail: "device name must not contain newlines".into(),
        });
    }
    let vault_path = std::path::PathBuf::from(&path);
    baluard_core::vault::creation::VaultCreator::new(&vault_path, &master_password, &device_name)
        .kdf_profile(baluard_core::types::KdfProfile::MobileLow)
        .execute()
        .map_err(|e| BaluardError::Creation {
            detail: e.to_string(),
        })?;
    let state = std::sync::Arc::new(baluard_runtime::VaultState::new(vault_path));
    state.open().await?;
    // Unlock before returning, matching create_vault_with_recovery: the
    // UI treats the returned handle as the live session.
    state.unlock(&master_password).await?;
    Ok(std::sync::Arc::new(MobileVault { state }))
}

/// Encrypted backup container bytes plus the verified entry count (for the
/// "Backup checked: N entries" toast).
#[derive(uniffi::Record)]
pub struct EncryptedBackup {
    pub container: Vec<u8>,
    pub entries: u32,
}

/// Result of creating a vault with recovery phrase returned.
#[derive(uniffi::Record)]
pub struct MobileCreateResult {
    pub vault: std::sync::Arc<MobileVault>,
    pub recovery_phrase: MobileRecoveryPhrase,
    /// Usually None: since kit-at-birth the CEREMONY phrase is the kit
    /// phrase on every vault, so creation surfaces one phrase only.
    /// Some only on a family conversion that had to mint a fresh kit for
    /// a legacy vault (the old phrase shown exactly once, then dead).
    pub kit_phrase: Option<String>,
}

/// Create a new vault and return both the vault handle and the 24-word recovery phrase.
/// [display_name] names the vault in the switcher (marker slug via
/// suggest_slug); blank resolves to "Personal", the CLI's own default.
/// [family] founds a family vault (team shape + Shared folder + kit).
#[uniffi::export(async_runtime = "tokio")]
pub async fn create_vault_with_recovery(
    path: String,
    display_name: Option<String>,
    master_password: String,
    device_name: String,
    family: bool,
) -> Result<MobileCreateResult, BaluardError> {
    let vault_path = std::path::PathBuf::from(&path);
    // Blank name falls back per purpose: the family vault must never be
    // silently named "Personal" (switcher identity comes from the marker slug).
    if device_name.contains(['\n', '\r']) {
        return Err(BaluardError::InvalidInput {
            detail: "device name must not contain newlines".into(),
        });
    }
    let display_name = match display_name.as_deref().map(str::trim) {
        Some(name) if !name.is_empty() => name.to_string(),
        _ if family => "Family".to_string(),
        _ => "Personal".to_string(),
    };
    let (_handle, secrets) = baluard_core::vault::creation::VaultCreator::new(
        &vault_path,
        &master_password,
        &device_name,
    )
    .kdf_profile(baluard_core::types::KdfProfile::MobileLow)
    .profile(Some(display_name.clone()), None)
    .slug(Some(baluard_core::vault::slug::suggest_slug(&display_name)))
    .family(family)
    .execute()
    .map_err(|e| BaluardError::Creation {
        detail: e.to_string(),
    })?;

    let state = std::sync::Arc::new(baluard_runtime::VaultState::new(vault_path));
    state.open().await?;
    // Unlock before returning: the adopted handle must be UNLOCKED or
    // every gated call (add, sync setup, git backup) fails with "Vault
    // is locked" right after creation — the UI believes the session is
    // unlocked, so the user could never recover without re-unlocking.
    state.unlock(&master_password).await?;
    Ok(MobileCreateResult {
        vault: std::sync::Arc::new(MobileVault { state }),
        recovery_phrase: MobileRecoveryPhrase {
            phrase: secrets.recovery_phrase.phrase(),
        },
        kit_phrase: secrets.kit_phrase.as_deref().cloned(),
    })
}

// ── Generator (plan §3.3 mobile_generate_password / mobile_generate_passphrase) ──
// Ported to baluard-core::generator 2026-07-23 (was desktop JS only). FFI-facing
// config records use u32 (not usize) because UniFFI prefers fixed-width ints
// at the boundary; usize is platform-dependent.

/// One request-catalog entry the admin publishes: the collection id
/// plus the plaintext display name requesters see when asking.
#[derive(uniffi::Record)]
pub struct MobileCatalogInput {
    pub collection_id: String,
    pub name: String,
}

#[derive(uniffi::Record)]
pub struct PasswordConfig {
    /// Password length (>= 1). Default 16.
    pub length: u32,
    pub upper: bool,
    pub numbers: bool,
    pub symbols: bool,
}

/// Options for [`generate_passphrase`]. Mirrors `baluard_core::generator::PassphraseOptions`.
#[derive(uniffi::Record)]
pub struct PassphraseConfig {
    /// Word count (>= 1). Default 5.
    pub word_count: u32,
    /// Separator between words (e.g. "-").
    pub separator: String,
    pub upper: bool,
    pub number: bool,
    pub symbol: bool,
}

/// Generate a random password. Uses OsRng (CSPRNG). Selection is unbiased
/// (unlike the legacy desktop JS which used modulo).
#[uniffi::export]
pub fn generate_password(config: PasswordConfig) -> Result<String, BaluardError> {
    let opts = baluard_core::generator::PasswordOptions {
        length: config.length as usize,
        upper: config.upper,
        numbers: config.numbers,
        symbols: config.symbols,
    };
    Ok(baluard_core::generator::generate_password(&opts)?)
}

/// Generate a random passphrase from the EFF-EN + BIP-39-ES wordlist, with
/// optional capitalize / insert-number / insert-symbol transforms.
#[uniffi::export]
pub fn generate_passphrase(config: PassphraseConfig) -> Result<String, BaluardError> {
    let opts = baluard_core::generator::PassphraseOptions {
        word_count: config.word_count as usize,
        separator: config.separator,
        upper: config.upper,
        number: config.number,
        symbol: config.symbol,
    };
    Ok(baluard_core::generator::generate_passphrase(&opts)?)
}

// ── Provider connection & device flow (Slice B) ──────────────────────

#[derive(uniffi::Enum)]
pub enum MobileProvider {
    GitHub,
    GitLab,
    Bitbucket,
    Codeberg,
}

impl From<MobileProvider> for baluard_core::providers::Provider {
    fn from(mp: MobileProvider) -> Self {
        match mp {
            MobileProvider::GitHub => Self::GitHub,
            MobileProvider::GitLab => Self::GitLab,
            MobileProvider::Bitbucket => Self::Bitbucket,
            MobileProvider::Codeberg => Self::Codeberg,
        }
    }
}

impl TryFrom<baluard_core::providers::Provider> for MobileProvider {
    type Error = BaluardError;

    fn try_from(p: baluard_core::providers::Provider) -> Result<Self, Self::Error> {
        match p {
            baluard_core::providers::Provider::GitHub => Ok(Self::GitHub),
            baluard_core::providers::Provider::GitLab => Ok(Self::GitLab),
            baluard_core::providers::Provider::Bitbucket => Ok(Self::Bitbucket),
            baluard_core::providers::Provider::Codeberg => Ok(Self::Codeberg),
        }
    }
}

#[derive(uniffi::Record)]
pub struct MobileProviderConfig {
    pub client_id: Option<String>,
    pub instance_url: Option<String>,
}

impl From<MobileProviderConfig> for baluard_core::providers::ProviderConfig {
    fn from(cfg: MobileProviderConfig) -> Self {
        baluard_core::providers::ProviderConfig {
            client_id: cfg.client_id,
            instance_url: cfg.instance_url,
            // Secrets ride env / the embedded default on mobile — never a
            // UI-passed record.
            client_secret: None,
        }
    }
}

#[derive(uniffi::Enum)]
pub enum MobileDeviceFlowStatus {
    Pending,
    Success,
    Expired,
    SlowDown,
}

#[derive(uniffi::Object)]
pub struct MobileDeviceFlow {
    session: baluard_core::providers::DeviceFlowSession,
    provider: baluard_core::providers::Provider,
    config: baluard_core::providers::ProviderConfig,
}

#[uniffi::export(async_runtime = "tokio")]
impl MobileDeviceFlow {
    pub fn user_code(&self) -> String {
        self.session.user_code.clone()
    }

    pub fn verification_uri(&self) -> String {
        self.session.verification_uri.clone()
    }

    pub fn expires_at(&self) -> u64 {
        self.session.expires_at
    }

    pub async fn poll(&self) -> Result<MobileDeviceFlowStatus, BaluardError> {
        let p = baluard_core::providers::provider_for(self.provider, self.config.clone()).map_err(
            |e| BaluardError::Provider {
                detail: e.to_string(),
            },
        )?;
        match p.device_flow_poll(&self.session).await {
            Ok(baluard_core::providers::DeviceFlowStatus::Success(token)) => {
                let user_info =
                    p.validate_token(&token)
                        .await
                        .map_err(|e| BaluardError::Provider {
                            detail: e.to_string(),
                        })?;
                baluard_core::providers::token::store_token(
                    self.provider,
                    &user_info.username,
                    &token,
                )
                .map_err(|e| BaluardError::Provider {
                    detail: format!("store token: {e}"),
                })?;
                let mut state =
                    baluard_core::providers::token::ProvidersState::load().map_err(|e| {
                        BaluardError::Provider {
                            detail: format!("load state: {e}"),
                        }
                    })?;
                state.set(user_info);
                state.save().map_err(|e| BaluardError::Provider {
                    detail: format!("save state: {e}"),
                })?;
                Ok(MobileDeviceFlowStatus::Success)
            }
            Ok(baluard_core::providers::DeviceFlowStatus::Pending) => {
                Ok(MobileDeviceFlowStatus::Pending)
            }
            Ok(baluard_core::providers::DeviceFlowStatus::Expired) => {
                Ok(MobileDeviceFlowStatus::Expired)
            }
            Ok(baluard_core::providers::DeviceFlowStatus::SlowDown { .. }) => {
                Ok(MobileDeviceFlowStatus::SlowDown)
            }
            Err(e) => Err(BaluardError::Provider {
                detail: e.to_string(),
            }),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn start_device_flow(
    provider: MobileProvider,
    config: MobileProviderConfig,
) -> Result<std::sync::Arc<MobileDeviceFlow>, BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    let p_cfg = baluard_core::providers::ProviderConfig::from(config);
    let session = baluard_runtime::providers::connect_device_flow(p_enum, p_cfg.clone()).await?;
    Ok(std::sync::Arc::new(MobileDeviceFlow {
        session,
        provider: p_enum,
        config: p_cfg,
    }))
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn connect_pat(
    provider: MobileProvider,
    token: String,
    config: MobileProviderConfig,
) -> Result<(), BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    let p_cfg = baluard_core::providers::ProviderConfig::from(config);
    baluard_runtime::providers::connect_pat(p_enum, &token, p_cfg).await?;
    Ok(())
}

/// Start a web-OAuth sign-in (GitHub on mobile): returns the authorization
/// URL to open in the phone's browser. The host-side loopback listener
/// catches the redirect; poll `web_oauth_status` until it reports success.
#[uniffi::export(async_runtime = "tokio")]
pub async fn web_oauth_start(
    provider: MobileProvider,
    config: MobileProviderConfig,
) -> Result<String, BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    let p_cfg = baluard_core::providers::ProviderConfig::from(config);
    baluard_runtime::providers::web_oauth_start(p_enum, p_cfg)
        .await
        .map_err(BaluardError::from)
}

/// Poll a web-OAuth session started by `web_oauth_start`. Returns the
/// status JSON `{"status":"pending"|"success"|"error", ...}`.
#[uniffi::export(async_runtime = "tokio")]
pub async fn web_oauth_status(provider: MobileProvider) -> Result<String, BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    baluard_runtime::providers::web_oauth_status(p_enum)
        .await
        .map_err(BaluardError::from)
}

#[derive(uniffi::Record)]
pub struct MobileRepo {
    pub name: String,
    pub full_name: String,
    pub clone_url: String,
    pub private: bool,
    pub vault_slug: Option<String>,
    pub vault_id: Option<String>,
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn list_vault_repos(provider: MobileProvider) -> Result<Vec<MobileRepo>, BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    let repos = baluard_runtime::providers::detect_vault_repos(p_enum).await?;
    Ok(repos
        .into_iter()
        .map(|r| MobileRepo {
            name: r.name,
            full_name: r.full_name,
            clone_url: r.clone_url,
            private: r.private,
            vault_slug: r.vault_slug,
            vault_id: r.vault_id.map(|id| id.to_string()),
        })
        .collect())
}

#[derive(uniffi::Object)]
pub struct MobileCloneJob {
    cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    done: std::sync::Arc<tokio::sync::Notify>,
    result: std::sync::Arc<tokio::sync::Mutex<Option<Result<(), BaluardError>>>>,
    completed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[uniffi::export(async_runtime = "tokio")]
impl MobileCloneJob {
    pub fn cancel(&self) {
        self.cancel_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Await clone completion. The start functions return the job
    /// immediately so cancel() can fire mid-clone; this is where the
    /// clone's error surfaces.
    pub async fn wait_done(&self) -> Result<(), BaluardError> {
        loop {
            let mut g = self.result.lock().await;
            if let Some(r) = g.take() {
                self.completed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                return r;
            }
            if self.completed.load(std::sync::atomic::Ordering::Relaxed) {
                // The first waiter already consumed (and surfaced) the
                // outcome; a late second caller just needs completion.
                return Ok(());
            }
            drop(g);
            self.done.notified().await;
        }
    }
}

/// Shared spawn for the clone starters: detached so the job (and its
/// cancel flag) reach the caller before the clone finishes.
fn spawn_clone(
    cancel_flag: std::sync::Arc<std::sync::atomic::AtomicBool>,
    fut: impl std::future::Future<Output = Result<(), BaluardError>> + Send + 'static,
) -> std::sync::Arc<MobileCloneJob> {
    let done = std::sync::Arc::new(tokio::sync::Notify::new());
    let result = std::sync::Arc::new(tokio::sync::Mutex::new(None));
    let done_c = done.clone();
    let result_c = result.clone();
    tokio::spawn(async move {
        let r = fut.await;
        *result_c.lock().await = Some(r);
        done_c.notify_one();
    });
    std::sync::Arc::new(MobileCloneJob {
        cancel_flag,
        done,
        result,
        completed: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    })
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn clone_vault_start(
    provider: MobileProvider,
    clone_url: String,
    local_path: String,
) -> Result<std::sync::Arc<MobileCloneJob>, BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    let path = std::path::PathBuf::from(local_path);
    let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_clone = cancel_flag.clone();

    Ok(spawn_clone(cancel_flag, async move {
        let inner: Result<(), baluard_core::BaluardError> =
            tokio::task::spawn_blocking(move || {
                baluard_runtime::providers::clone_and_register(
                    Some(p_enum),
                    &clone_url,
                    &path,
                    Some(flag_clone),
                )
            })
            .await
            .map_err(|e| BaluardError::Vault {
                detail: e.to_string(),
            })?;
        let r: Result<(), BaluardError> = inner.map_err(BaluardError::from);
        r
    }))
}

/// Custom-remote clone: no provider, request-time credentials. The
/// credentials ride the shared callback machinery into the clone and
/// persist into the cloned vault's device-local files after the rename.
/// Payload JSON: {token?, username?, ssh_passphrase?, ssh_key_b64?}.
#[uniffi::export(async_runtime = "tokio")]
pub async fn clone_vault_start_custom(
    clone_url: String,
    local_path: String,
    credentials_json: Option<String>,
) -> Result<std::sync::Arc<MobileCloneJob>, BaluardError> {
    use base64::Engine as _;
    let creds = match credentials_json.as_deref() {
        None | Some("") => None,
        Some(json) => {
            let v: serde_json::Value =
                serde_json::from_str(json).map_err(|e| BaluardError::InvalidInput {
                    detail: format!("invalid credentials payload: {e}"),
                })?;
            let token = v["token"].as_str().unwrap_or("");
            let username = v["username"].as_str().unwrap_or("");
            let passphrase = v["ssh_passphrase"].as_str().unwrap_or("");
            let key_b64 = v["ssh_key_b64"].as_str().unwrap_or("");
            if token.is_empty()
                && username.is_empty()
                && passphrase.is_empty()
                && key_b64.is_empty()
            {
                None
            } else {
                let ssh_key_pem = if key_b64.is_empty() {
                    None
                } else {
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(key_b64.trim())
                        .map_err(|_| BaluardError::InvalidInput {
                            detail: "ssh_key_b64 is not valid base64".into(),
                        })?;
                    Some(
                        String::from_utf8(bytes).map_err(|_| BaluardError::InvalidInput {
                            detail: "SSH key material is not valid UTF-8".into(),
                        })?,
                    )
                };
                let host = baluard_core::sync::credentials::extract_host(&clone_url)
                    .filter(|h| !h.is_empty())
                    .ok_or_else(|| BaluardError::InvalidInput {
                        detail: "cannot derive the host from the clone URL".into(),
                    })?;
                Some(
                    baluard_core::sync::credentials::CredentialConfig::in_memory(
                        if token.is_empty() {
                            None
                        } else {
                            Some(token.to_string())
                        },
                        if username.is_empty() {
                            None
                        } else {
                            Some(username.to_string())
                        },
                        ssh_key_pem,
                        if passphrase.is_empty() {
                            None
                        } else {
                            Some(passphrase.to_string())
                        },
                        Some(host),
                    )
                    .with_url_hint(&clone_url),
                )
            }
        }
    };
    let path = std::path::PathBuf::from(local_path);
    let cancel_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag_clone = cancel_flag.clone();

    Ok(spawn_clone(cancel_flag, async move {
        let inner: Result<(), baluard_core::BaluardError> =
            tokio::task::spawn_blocking(move || {
                baluard_runtime::providers::clone_and_register_with_credentials(
                    None,
                    &clone_url,
                    &path,
                    Some(flag_clone),
                    creds,
                )
            })
            .await
            .map_err(|e| BaluardError::Vault {
                detail: e.to_string(),
            })?;
        let r: Result<(), BaluardError> = inner.map_err(BaluardError::from);
        r
    }))
}

/// Custom-remote test connection: an ls-remote pre-flight. Returns
/// {ok:true} or {ok:false, kind, detail} where kind distinguishes an
/// untrusted host key (chain into the trust flow), an auth rejection, an
/// empty remote, and everything unreachable. Stores nothing.
#[uniffi::export(async_runtime = "tokio")]
pub async fn git_probe(
    url: String,
    credentials_json: Option<String>,
) -> Result<String, BaluardError> {
    let creds = match credentials_json.as_deref() {
        None | Some("") => None,
        Some(json) => {
            let v: serde_json::Value =
                serde_json::from_str(json).map_err(|e| BaluardError::InvalidInput {
                    detail: format!("invalid credentials payload: {e}"),
                })?;
            let token = v["token"].as_str().unwrap_or("");
            let username = v["username"].as_str().unwrap_or("");
            let passphrase = v["ssh_passphrase"].as_str().unwrap_or("");
            let key_b64 = v["ssh_key_b64"].as_str().unwrap_or("");
            if token.is_empty()
                && username.is_empty()
                && passphrase.is_empty()
                && key_b64.is_empty()
            {
                None
            } else {
                Some(baluard_runtime::sync::RemoteCredentials {
                    token: (!token.is_empty()).then(|| token.to_string()),
                    username: (!username.is_empty()).then(|| username.to_string()),
                    ssh_key_b64: (!key_b64.is_empty()).then(|| key_b64.to_string()),
                    ssh_passphrase: (!passphrase.is_empty()).then(|| passphrase.to_string()),
                    port_hint: None,
                })
            }
        }
    };
    let outcome = tokio::task::spawn_blocking(move || {
        baluard_runtime::sync::probe_remote(&url, creds.as_ref())
    })
    .await
    .map_err(|e| BaluardError::Network {
        detail: format!("join: {e}"),
    })??;
    match outcome {
        baluard_runtime::sync::ProbeOutcome::Reachable => Ok(r#"{"ok": true}"#.to_string()),
        baluard_runtime::sync::ProbeOutcome::Failed { kind, detail } => {
            Ok(serde_json::json!({ "ok": false, "kind": kind, "detail": detail }).to_string())
        }
    }
}

/// Bless a daemon-observed SSH host key by attempt id. Device-level:
/// during a first clone there is no vault and no session token, so this
/// is deliberately pre-unlock. Commits only what the daemon itself
/// observed.
#[uniffi::export(async_runtime = "tokio")]
pub async fn git_hostkey_trust(attempt_id: String) -> Result<String, BaluardError> {
    tokio::task::spawn_blocking(move || {
        let trusted = baluard_runtime::sync::trust_host_key(&attempt_id)?;
        Ok(serde_json::json!({
            "trusted": true,
            "host": trusted.host,
            "port": trusted.port,
            "key_type": trusted.key_type,
            "fingerprint": trusted.fingerprint,
        })
        .to_string())
    })
    .await
    .map_err(|e| BaluardError::Network {
        detail: format!("join: {e}"),
    })?
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn enroll_device_with_phrase(
    vault_path: String,
    master_password: String,
    recovery_phrase: String,
    device_name: String,
) -> Result<std::sync::Arc<MobileVault>, BaluardError> {
    let path = std::path::PathBuf::from(&vault_path);
    let pass_for_enroll = master_password.clone();
    let handle = tokio::task::spawn_blocking(move || {
        baluard_runtime::providers::enroll_device_pre_unlock(
            &path,
            &pass_for_enroll,
            &recovery_phrase,
            &device_name,
        )
    })
    .await
    .map_err(|e| BaluardError::Crypto {
        detail: e.to_string(),
    })??;

    let state = std::sync::Arc::new(baluard_runtime::VaultState::new(handle.path.clone()));
    state.open().await?;
    state.unlock(&master_password).await?;

    Ok(std::sync::Arc::new(MobileVault { state }))
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn provider_disconnect(provider: MobileProvider) -> Result<(), BaluardError> {
    let p_enum = baluard_core::providers::Provider::from(provider);
    baluard_runtime::providers::disconnect(p_enum).await?;
    Ok(())
}

/// Locked background pull (mobile background sync, ADR 0089 §3.5):
/// fetch remote git objects WITHOUT unlocking. No decryption, no checkout,
/// no state transition — the next unlock's pull consumes the fetched
/// objects. Called by the Android WorkManager job (opt-in background sync)
/// with the vault path; works on a locked vault by design. Returns true when
/// the remote moved ahead of the local HEAD (objects fetched for later).
#[uniffi::export(async_runtime = "tokio")]
pub async fn background_fetch(path: String) -> Result<bool, BaluardError> {
    let vault_path = std::path::PathBuf::from(path);
    tokio::task::spawn_blocking(move || baluard_runtime::sync::fetch_locked(&vault_path))
        .await
        .map_err(|e| BaluardError::Network {
            detail: format!("join: {e}"),
        })?
        .map_err(BaluardError::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Methods whose success writes git-tracked vault content: the body fires nudge_after_tracked_mutation after the domain call.
    const NUDGE_METHODS: &[&str] = &[
        "import_data",
        "import_encrypted_backup",
        "rotate_recovery_phrase",
        "device_revoke",
        "space_kit_enable",
        "space_kit_disable",
        "group_create",
        "group_rename",
        "group_delete",
        "group_member_add",
        "group_member_remove",
        "avatar_set",
        "import_shared_package",
        "add_cipher",
        "update_cipher",
        "convert_cipher",
        "delete_cipher",
        "attach_compact",
        "attach_upload",
        "attach_delete",
        "archive_cipher",
        "unarchive_cipher",
        "restore_cipher",
        "resolve_conflict_keep_both",
        "resolve_conflict",
        "create_folder",
        "rename_folder",
        "delete_folder",
        "create_tag",
        "delete_tag",
        "generator_history_add",
        "generator_history_clear",
        "set_collection",
        "collection_request_access",
        "collection_requests_withdraw",
        "collection_requests_approve",
        "collection_requests_deny",
        "member_invite",
        "join_requests_stage",
        "join_requests_approve",
        "join_requests_deny",
        "approve_standalone",
        "deny_standalone",
        "deny_enroll",
        "begin_remote_enroll",
        "cancel_remote_enroll",
        "collection_grant",
        "collection_revoke",
        "space_prepare",
        "space_flip",
        "space_convert_family",
        "collection_create",
        "collection_rename",
        "collection_delete",
        "collection_catalog_set",
        "member_reset",
        "member_replace_device",
        "member_transfer",
        "member_claim",
        "member_remove",
        "member_leave_file",
        "member_leave_approve",
        "member_set_role",
        "passkey_store_registered",
        "contact_import_card",
        "contact_mark_verified",
        "contact_remove",
        "outbox_publish",
        "outbox_unpublish",
        "outbox_revoke",
        "outbox_link",
        "outbox_forget",
        "outbox_resync",
        "join_introduce",
    ];
    /// Methods that must NOT nudge: reads and exports; device-local writes (data_dir, keystore, git config, trust rows); flows that run their own cycle (setup_sync, approve_enroll); writers that self-nudge inside the runtime (set_settings, space_settings_set, autofill_add_uri, attach_resolve).
    const SKIP_NUDGE_METHODS: &[&str] = &[
        "unlock",
        "lock",
        "unlock_with_kek",
        "is_unlocked",
        "set_autosync_allowed",
        "set_nudge_policy",
        "list_ciphers",
        "get_cipher",
        "export_data",
        "export_encrypted_backup",
        "reprompt_verify",
        "git_credentials_set",
        "git_remote_url",
        "setup_sync",
        "setup_sync_custom",
        "setup_sync_folder",
        "devices_list",
        "space_kit_status",
        "groups_list",
        "health_report",
        "avatar_get",
        "open_shared_contact",
        "export_guest_reveal",
        "autofill_query",
        "autofill_app_trust",
        "autofill_app_reject",
        "autofill_add_uri",
        "attach_status",
        "attach_ack",
        "msg_board_status",
        "msg_board_ack",
        "attach_resolve",
        "attach_download",
        "totp_code",
        "sync_on_unlock",
        "sync_on_mutation",
        "sync_on_foreground",
        "sync_on_background",
        "sync_pull_now",
        "sync_now",
        "activate_autosync_after_remote",
        "sync_offline_tick",
        "sync_status",
        "p2p_status",
        "p2p_enable",
        "p2p_disable",
        "p2p_sync",
        "list_totp_ciphers",
        "list_archived_ciphers",
        "list_trash_ciphers",
        "ssh_generate_key",
        "fetch_favicon",
        "favicon_backfill_start",
        "vault_diagnostics",
        "get_pending_conflict_details",
        "should_auto_lock",
        "vault_id",
        "list_folders",
        "list_tags",
        "get_settings",
        "set_settings",
        "generator_history_list",
        "collections_list",
        "collection_requests_mine",
        "collection_requests_list",
        "collection_catalog_list",
        "members_list",
        "join_requests_list",
        "standalone_requests",
        "enroll_requests",
        "approve_enroll",
        "poll_remote_enroll",
        "my_role",
        "is_admin_device",
        "space_settings_get",
        "space_settings_set",
        "space_status",
        "approvals_list",
        "policies_list",
        "notices_list",
        "activity_events",
        "activity_refusals",
        "member_leave_list",
        "passkey_provider_register",
        "passkey_provider_assert",
        "passkey_consume_assertion",
        "contacts_list",
        "my_contact_card",
        "outbox_list",
        "outbox_links",
        "outbox_read",
        "outbox_entries",
        "join_poll",
        "poll",
        "wait_done",
    ];

    /// Sync-contract coverage: every public async method on MobileVault must
    /// be classified in exactly one of the two tables. A new mutating method
    /// missing from NUDGE_METHODS fails here instead of silently skipping
    /// sync on the next mobile mutation; a stale entry (renamed or removed
    /// method) fails the same way.
    #[test]
    fn mobilevault_methods_are_sync_classified() {
        let src = include_str!("lib.rs");
        let mut names: std::collections::BTreeSet<String> = Default::default();
        for line in src.lines() {
            let Some(rest) = line.strip_prefix("    pub async fn ") else {
                continue;
            };
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !name.is_empty() {
                names.insert(name);
            }
        }
        assert!(!names.is_empty(), "scan found no MobileVault methods");

        for n in &names {
            let in_nudge = NUDGE_METHODS.contains(&n.as_str());
            let in_skip = SKIP_NUDGE_METHODS.contains(&n.as_str());
            assert!(
                in_nudge ^ in_skip,
                "{n} must be in exactly one of NUDGE_METHODS / SKIP_NUDGE_METHODS"
            );
        }
        for n in NUDGE_METHODS.iter().chain(SKIP_NUDGE_METHODS.iter()) {
            assert!(
                names.contains(*n),
                "classification table entry {n} is not a MobileVault method"
            );
        }
        // Spot pins from the sync-nudge audit: the original gaps must stay
        // covered. A future edit that drops any of these fails here.
        for n in [
            "add_cipher",
            "delete_cipher",
            "restore_cipher",
            "member_set_role",
            "contact_import_card",
            "passkey_store_registered",
            "collection_create",
        ] {
            assert!(
                NUDGE_METHODS.contains(&n),
                "{n} must stay classified as nudging"
            );
        }
        assert!(
            !NUDGE_METHODS.contains(&"approve_enroll"),
            "approve_enroll runs its own commit+push and must stay in the skip list"
        );
    }

    #[test]
    fn recovery_sheet_txt_routes_to_core() {
        let phrase = generate_recovery_phrase().unwrap().phrase;
        let bytes =
            recovery_sheet_bytes("txt".into(), "T".into(), "W".into(), phrase.clone()).unwrap();
        let txt = String::from_utf8(bytes).unwrap();
        assert!(txt.starts_with("T\n"));
        for word in phrase.split_whitespace() {
            assert!(txt.contains(word));
        }
    }

    #[test]
    fn recovery_sheet_pdf_routes_to_core() {
        let phrase = generate_recovery_phrase().unwrap().phrase;
        let bytes = recovery_sheet_bytes("pdf".into(), "T".into(), "W".into(), phrase).unwrap();
        assert!(bytes.starts_with(b"%PDF-1.4\n"));
        assert!(bytes.ends_with(b"%%EOF\n"));
    }

    #[test]
    fn recovery_sheet_rejects_bad_format_and_word_count() {
        let phrase = generate_recovery_phrase().unwrap().phrase;
        let err =
            recovery_sheet_bytes("md".into(), "T".into(), "W".into(), phrase.clone()).unwrap_err();
        assert!(err.to_string().contains("unknown recovery sheet format"));
        let err =
            recovery_sheet_bytes("txt".into(), "T".into(), "W".into(), "one two three".into())
                .unwrap_err();
        assert!(err.to_string().contains("exactly 24 words, got 3"));
    }

    // Mirrors the legacy core test that was removed when the FFI surface
    // consolidated into this crate. Proves the three consolidated fns still
    // work from their new home.
    #[tokio::test]
    async fn consolidated_ffi_surface_works() {
        assert_eq!(mobile_version(), 4);
        let phrase = generate_recovery_phrase().unwrap().phrase;
        assert_eq!(
            phrase.split_whitespace().count(),
            24,
            "BIP-39 must be 24 words"
        );

        let mut params = baluard_core::types::KdfParams::from_profile(
            baluard_core::types::KdfProfile::MobileLow,
        );
        params.salt = vec![0u8; 32];
        let key = baluard_core::crypto::kdf::derive_kek("password123", &params).unwrap();
        assert_eq!(key.len(), 32, "KEK must be 32 bytes (AES-256)");
    }

    #[test]
    fn ffi_generator_password_default() {
        let cfg = PasswordConfig {
            length: 16,
            upper: true,
            numbers: true,
            symbols: true,
        };
        let p = generate_password(cfg).unwrap();
        assert_eq!(p.len(), 16);
        assert!(p.is_ascii());
    }

    #[test]
    fn ffi_generator_passphrase_word_count() {
        let cfg = PassphraseConfig {
            word_count: 6,
            separator: ".".into(),
            upper: false,
            number: false,
            symbol: false,
        };
        let pp = generate_passphrase(cfg).unwrap();
        assert_eq!(pp.split('.').count(), 6, "6 words joined by separator");
    }

    #[test]
    fn ffi_generator_password_lower_only() {
        let cfg = PasswordConfig {
            length: 100,
            upper: false,
            numbers: false,
            symbols: false,
        };
        let p = generate_password(cfg).unwrap();
        assert!(p.chars().all(|c| c.is_ascii_lowercase()));
    }

    // ── Phase 2 vault lifecycle (in-process, real crypto) ────────────────
    //
    // Proves the MobileVault Object + open/create/unlock/lock surface against
    // a real vault on disk (VaultCreator writes the keywrap + manifest, then
    // MobileVault::unlock runs the actual Argon2id KDF + keywrap verification).
    // Same crypto path mobile runs on-device; if it passes here the FFI
    // boundary is sound and only the Kotlin/UI glue is unverified.
    #[tokio::test]
    async fn vault_create_open_unlock_lock_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let password = "test-master-password".to_string();

        // Create a brand-new vault on disk.
        let vault = create_vault(path.clone(), password.clone(), "test-device".to_string())
            .await
            .expect("create_vault should succeed on a fresh dir");
        assert!(
            vault.is_unlocked().await,
            "create_vault returns the live UNLOCKED session"
        );

        // Unlock with the master password (Argon2id + keywrap verify).
        vault
            .unlock(password.clone())
            .await
            .expect("unlock with correct password should succeed");
        assert!(
            vault.is_unlocked().await,
            "vault should be unlocked after unlock()"
        );

        // Wrong password fails closed. Re-open a fresh handle so the
        // already-unlocked fast-path doesn't short-circuit.
        let vault2 = open_vault(path.clone())
            .await
            .expect("re-open should succeed");
        assert!(!vault2.is_unlocked().await);
        let wrong = vault2.unlock("wrong-password".to_string()).await;
        assert!(wrong.is_err(), "wrong password must fail closed");
        assert!(
            !vault2.is_unlocked().await,
            "failed unlock must leave vault locked"
        );

        // Lock the unlocked vault: keys zeroize, is_unlocked -> false.
        vault
            .lock()
            .await
            .expect("lock should succeed on an unlocked vault");
        assert!(
            !vault.is_unlocked().await,
            "lock must zeroize the in-memory handle"
        );
    }

    // ── Phase 3/4 cipher CRUD (in-process, real encryption) ─────────────
    //
    // Proves the full cipher lifecycle through the FFI: add (encrypts under
    // the item key), list (index read), get (decrypt), delete. Uses the daemon
    // wire JSON format (plan defers the typed CipherKind enum to the §10
    // security review; JSON passthrough is the interim surface).
    #[tokio::test]
    async fn cipher_crud_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        // Empty vault: list is empty.
        assert!(vault.list_ciphers().await.unwrap().is_empty());

        // Add a login cipher (daemon wire format).
        let payload = serde_json::json!({
            "name": "GitHub",
            "kind": {
                "type": "login",
                "data": {
                    "username": "esteban",
                    "password": "hunter2",
                    "uris": [],
                    "totp_uri": null,
                    "autofill_on_page_load": false,
                    "password_revision_date": null,
                    "favicon": null,
                    "fido2_credentials": null
                }
            }
        })
        .to_string();
        let id = vault
            .add_cipher(payload)
            .await
            .expect("add_cipher should succeed");
        assert!(!id.is_empty(), "add_cipher returns the new cipher id");

        // List reflects it.
        let metas = vault.list_ciphers().await.unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].name, "GitHub");
        assert_eq!(metas[0].cipher_type, "login");
        assert_eq!(metas[0].username.as_deref(), Some("esteban"));

        // Get (decrypted) returns plaintext field values.
        let got = serde_json::from_str::<serde_json::Value>(
            &vault.get_cipher(id.clone(), true).await.unwrap(),
        )
        .unwrap();
        assert_eq!(got["name"], "GitHub");
        assert!(
            got.to_string().contains("hunter2"),
            "decrypted get exposes the password"
        );

        // Delete.
        vault
            .delete_cipher(id)
            .await
            .expect("delete_cipher should succeed");
        assert!(
            vault.list_ciphers().await.unwrap().is_empty(),
            "vault empty after delete"
        );
    }

    // ── G2: import/export through the FFI (real vault, real crypto) ─────
    #[tokio::test]
    async fn passkey_provider_flow_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let challenge = "Y2hhbGxlbmdlLWJ5dGVzLWZpeGVkLTEyMzQ1Njc4";
        // The credential manager delivers the INNER creation options (no W3C
        // publicKey wrapper); androidx validates user.name at the top level.
        let request = serde_json::json!({
            "rp": {"id": "example.com", "name": "Example"},
            "user": {
                "id": "dGVzdC11c2VyLWlkLTAwMDE",
                "name": "u@example.com",
                "displayName": "User One"
            },
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "authenticatorSelection": {
                "residentKey": "required",
                "userVerification": "required"
            },
            "extensions": {"credProps": true}
        })
        .to_string();

        let reg = vault
            .passkey_provider_register(
                request.clone(),
                "https://example.com".into(),
                None,
                None,
                true,
            )
            .await
            .expect("provider register");
        let r: serde_json::Value = serde_json::from_str(&reg).unwrap();
        let ceremony_id = r["ceremony_id"].as_str().unwrap().to_string();
        assert_eq!(r["rp_id"], "example.com");
        assert_eq!(r["user_name"], "u@example.com");
        // Browser-shaped response: base64url string fields.
        // The attestation rides the envelope one level deeper: the
        // PublicKeyCredential object itself is `attestation_response`.
        let att = &r["attestation_response"];
        assert!(att["response"]["authenticatorData"].is_string());
        assert!(att["response"]["clientDataJSON"].is_string());
        assert_eq!(att["type"], "public-key");
        assert_eq!(
            att["clientExtensionResults"]["credProps"]["rk"],
            serde_json::json!(true)
        );

        // Pending credential is consumed into a new Login.
        let stored = vault
            .passkey_store_registered(
                ceremony_id.clone(),
                None,
                Some(r#"{"name":"Example"}"#.into()),
            )
            .await
            .expect("store registered");
        let s: serde_json::Value = serde_json::from_str(&stored).unwrap();
        let cipher_id = s["cipher_id"].as_str().unwrap().to_string();
        assert_eq!(s["credential_id"], r["credential_id"]);
        assert_eq!(vault.list_ciphers().await.unwrap().len(), 1);

        // The stored entry is assertable through the provider surface.
        let assertion_request = serde_json::json!({
            "challenge": challenge,
            "rpId": "example.com",
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": r["credential_id"]}]
        })
        .to_string();
        let assertion = vault
            .passkey_provider_assert(
                assertion_request.clone(),
                "https://example.com".into(),
                r["credential_id"].as_str().unwrap().into(),
                None,
                None,
                true,
            )
            .await
            .expect("provider assert");
        let a: serde_json::Value = serde_json::from_str(&assertion).unwrap();
        assert_eq!(a["new_counter"], 0, "synced model keeps the counter zero");
        assert!(a["assertion_response"]["response"]["signature"].is_string());
        assert!(a["assertion_response"]["response"]["userHandle"].is_string());
        let consumed = vault
            .passkey_consume_assertion(a["ceremony_id"].as_str().unwrap().into())
            .await
            .expect("consume assertion");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&consumed).unwrap()["recorded"],
            0
        );

        // UV gate: Required plus no grant refuses with the machine
        // marker clients answer by reprompting (master password on
        // mobile) and retrying with the grant set.
        let err = vault
            .passkey_provider_assert(
                assertion_request.clone(),
                "https://example.com".into(),
                r["credential_id"].as_str().unwrap().into(),
                None,
                None,
                false,
            )
            .await
            .expect_err("required UV without a grant must fail");
        assert!(
            format!("{err}").contains("passkey:uv-required"),
            "got: {err}"
        );

        // Pending state stays Rust-side: the FFI response never carries the
        // private key, and the stored cipher holds it encrypted.
        let reg_text = reg.to_string();
        assert!(!reg_text.contains("private_key"), "key leaked over FFI");
        let detail = vault
            .get_cipher(cipher_id, true)
            .await
            .expect("cipher readable");
        assert!(detail.to_string().contains("private_key"));
    }

    #[tokio::test]
    async fn passkey_provider_rejects_mismatched_rp_and_uses_client_data_hash() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let challenge = "Y2hhbGxlbmdlLWJ5dGVzLWZpeGVkLTEyMzQ1Njc4";
        // 32-byte clientDataHash (base64url) as supplied by iOS ASPasskeyCredentialRequest.
        let client_data_hash = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        let bad_rp_request = serde_json::json!({
            "rp": {"id": "evil.com", "name": "Evil"},
            "user": {
                "id": "dGVzdC11c2VyLWlkLTAwMDE",
                "name": "u@example.com",
                "displayName": "User One"
            },
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}]
        })
        .to_string();

        let err = vault
            .passkey_provider_register(
                bad_rp_request,
                "https://example.com".into(),
                None,
                Some(client_data_hash.into()),
                true,
            )
            .await
            .expect_err("mismatched rp.id for origin must fail");
        assert!(
            format!("{err}").contains("not valid for origin"),
            "got: {err}"
        );

        let public_suffix_request = serde_json::json!({
            "rp": {"id": "com", "name": "com"},
            "user": {
                "id": "dGVzdC11c2VyLWlkLTAwMDE",
                "name": "u@example.com",
                "displayName": "User One"
            },
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}]
        })
        .to_string();
        let err = vault
            .passkey_provider_register(
                public_suffix_request,
                "https://example.com".into(),
                None,
                Some(client_data_hash.into()),
                true,
            )
            .await
            .expect_err("public suffix rp.id must fail");
        assert!(
            format!("{err}").contains("not valid for origin"),
            "got: {err}"
        );

        // Valid OS-aligned origin + rp.id with clientDataHash succeeds.
        let valid_reg_request = serde_json::json!({
            "rp": {"id": "example.com", "name": "example.com"},
            "user": {
                "id": "dGVzdC11c2VyLWlkLTAwMDE",
                "name": "u@example.com",
                "displayName": "User One"
            },
            "challenge": challenge,
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}]
        })
        .to_string();
        let reg = vault
            .passkey_provider_register(
                valid_reg_request,
                "https://example.com".into(),
                None,
                Some(client_data_hash.into()),
                true,
            )
            .await
            .expect("valid iOS clientDataHash registration");
        let r: serde_json::Value = serde_json::from_str(&reg).unwrap();
        let cred_id = r["credential_id"].as_str().unwrap().to_string();
        vault
            .passkey_store_registered(
                r["ceremony_id"].as_str().unwrap().into(),
                None,
                Some(r#"{"name":"example.com"}"#.into()),
            )
            .await
            .unwrap();

        // Assertion with mismatched rpId for origin must fail.
        let bad_assert = serde_json::json!({
            "challenge": challenge,
            "rpId": "evil.com",
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": cred_id}]
        })
        .to_string();
        let err = vault
            .passkey_provider_assert(
                bad_assert,
                "https://example.com".into(),
                cred_id.clone(),
                None,
                Some(client_data_hash.into()),
                true,
            )
            .await
            .expect_err("mismatched assertion rpId must fail");
        assert!(
            format!("{err}").contains("not valid for origin"),
            "got: {err}"
        );

        // Valid assertion with clientDataHash succeeds and returns signature + authenticatorData.
        let good_assert = serde_json::json!({
            "challenge": challenge,
            "rpId": "example.com",
            "userVerification": "required",
            "allowCredentials": [{"type": "public-key", "id": cred_id}]
        })
        .to_string();
        let assertion = vault
            .passkey_provider_assert(
                good_assert,
                "https://example.com".into(),
                cred_id,
                None,
                Some(client_data_hash.into()),
                true,
            )
            .await
            .expect("valid iOS clientDataHash assertion");
        let a: serde_json::Value = serde_json::from_str(&assertion).unwrap();
        assert!(a["assertion_response"]["response"]["authenticatorData"].is_string());
        assert!(a["assertion_response"]["response"]["signature"].is_string());
    }

    #[tokio::test]
    async fn import_export_roundtrip_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        // Import a minimal Bitwarden JSON payload (one folder, one login).
        let bw = serde_json::json!({
            "folders": [{"id": "f1", "name": "Work"}],
            "items": [{
                "id": "i1", "folderId": "f1", "type": 1, "name": "GH",
                "login": {"username": "u", "password": "p", "uris": []}
            }]
        })
        .to_string();
        let summary = vault
            .import_data("bw-json".into(), bw.into_bytes())
            .await
            .expect("bw-json import should succeed");
        let s: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(s["imported"].as_u64(), Some(1), "summary: {summary}");
        assert_eq!(vault.list_ciphers().await.unwrap().len(), 1);

        // Export: Bitwarden JSON round-trips the entry (and its folder).
        let exported = vault.export_data("bw-json".into()).await.unwrap();
        let ex: serde_json::Value = serde_json::from_str(&exported).unwrap();
        assert_eq!(ex["items"].as_array().unwrap().len(), 1);
        assert_eq!(ex["items"][0]["name"], "GH");
        assert_eq!(ex["folders"].as_array().unwrap().len(), 1);

        // Export: the Baluard backup format carries our own header and the
        // entry in the domain model; re-importing it must also work.
        let backup = vault.export_data("baluard".into()).await.unwrap();
        let b: serde_json::Value = serde_json::from_str(&backup).unwrap();
        assert_eq!(b["format"], "baluard.vault");
        assert_eq!(b["version"], 1);
        assert_eq!(b["manifest"]["cipher_count"], 1);
        assert_eq!(b["ciphers"][0]["name"], "GH");
        let re = vault
            .import_data("baluard".into(), backup.into_bytes())
            .await
            .expect("baluard import should succeed");
        let rs: serde_json::Value = serde_json::from_str(&re).unwrap();
        assert_eq!(rs["imported"].as_u64(), Some(1), "summary: {re}");

        // CSV export carries the login row.
        let csv = vault.export_data("bw-csv".into()).await.unwrap();
        assert!(csv.contains("GH"), "csv should carry the entry name");

        // Unknown formats fail closed on both directions.
        assert!(vault.import_data("md".into(), b"x".to_vec()).await.is_err());
        assert!(vault.export_data("pdf".into()).await.is_err());
    }

    #[tokio::test]
    async fn groups_health_avatar_roundtrip_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        // G21: avatar set/get/remove roundtrip (1x1 PNG bytes).
        let png: Vec<u8> = vec![
            0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48,
            0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78,
            0x9C, 0x62, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
        ];
        use base64::Engine;
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png);
        vault
            .avatar_set(format!("{{\"data\":\"{b64}\",\"ext\":\"png\"}}"))
            .await
            .expect("avatar set");
        let got = vault.avatar_get().await.expect("avatar get");
        assert_eq!(got, b64, "avatar roundtrip");
        vault
            .avatar_set("{\"data\":\"\",\"ext\":\"png\"}".to_string())
            .await
            .expect("avatar remove");
        assert_eq!(vault.avatar_get().await.unwrap(), "", "avatar cleared");

        // G13: group create, member add (self), list, rename.
        let created = vault
            .group_create("{\"name\":\"Guardians\"}".to_string())
            .await
            .expect("group create");
        let gid = (serde_json::from_str::<serde_json::Value>(&created).unwrap())["id"]
            .as_str()
            .unwrap()
            .to_string();
        let members = vault.members_list().await.unwrap();
        let mid =
            (serde_json::from_str::<serde_json::Value>(&members).unwrap())["members"][0]["id"]
                .as_str()
                .unwrap()
                .to_string();
        vault
            .group_member_add(format!("{{\"id\":\"{gid}\",\"member_id\":\"{mid}\"}}"))
            .await
            .expect("member add");
        let listed = vault.groups_list().await.unwrap();
        let v: serde_json::Value = serde_json::from_str(&listed).unwrap();
        assert_eq!(v["groups"][0]["name"], "Guardians");
        assert_eq!(v["groups"][0]["members"][0], mid.as_str());
        vault
            .group_rename(format!("{{\"id\":\"{gid}\",\"name\":\"Family\"}}"))
            .await
            .expect("rename");
        let listed = vault.groups_list().await.unwrap();
        assert!(listed.contains("\"Family\""));
        vault
            .group_delete(format!("{{\"id\":\"{gid}\"}}"))
            .await
            .expect("delete");
        assert!(vault.groups_list().await.unwrap().contains("\"groups\":[]"));

        // G19: health report over a strong-password vault is clean.
        let report = vault.health_report().await.expect("health");
        let hv: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert!(hv["weak"].as_array().unwrap().is_empty());
        assert!(hv["reused"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn encrypted_backup_roundtrip_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let bw = serde_json::json!({
            "items": [{
                "id": "i1", "type": 1, "name": "GH",
                "login": {"username": "u", "password": "p", "uris": []}
            }]
        })
        .to_string();
        vault
            .import_data("bw-json".into(), bw.into_bytes())
            .await
            .unwrap();

        // Encrypted export: container carries the magic, entries verified.
        let backup = vault
            .export_encrypted_backup("backup-phrase-2026".to_string())
            .await
            .expect("encrypted export");
        assert_eq!(&backup.container[..6], b"BLDBAK");
        assert_eq!(backup.entries, 1);

        // Wrong passphrase fails with the single generic error; right one
        // restores the entry into the same vault (fresh UUIDs double it).
        let wrong = vault
            .import_encrypted_backup("not-the-passphrase".to_string(), backup.container.clone())
            .await
            .expect_err("wrong passphrase");
        assert!(matches!(wrong, BaluardError::Vault { .. }));
        let summary = vault
            .import_encrypted_backup("backup-phrase-2026".to_string(), backup.container)
            .await
            .expect("encrypted import");
        let s: serde_json::Value = serde_json::from_str(&summary).unwrap();
        assert_eq!(s["imported"].as_u64(), Some(1), "summary: {summary}");
    }

    /// Level 2 contact check across the FFI: this device's card imports
    /// into a fresh peer view of the same vault, lands at Channel, and
    /// verify flips it — the state the admin-rank gates read.
    #[tokio::test]
    async fn contacts_level2_roundtrip_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        // Own card: the code both sides compare.
        let mine = vault.my_contact_card().await.unwrap();
        let mine: serde_json::Value = serde_json::from_str(&mine).unwrap();
        assert!(!mine["card"].as_str().unwrap().is_empty());
        assert_eq!(mine["verification_code"].as_str().unwrap().len(), 16);

        // Self-import is the same machinery a peer's card rides: land at
        // Channel, then the check flips the row to verified.
        vault
            .contact_import_card(mine["card"].as_str().unwrap().to_string())
            .await
            .unwrap();
        let list = vault.contacts_list().await.unwrap();
        let list: serde_json::Value = serde_json::from_str(&list).unwrap();
        let row = list["contacts"].as_array().unwrap()[0].clone();
        let pubkey = row["identity_signing_pubkey"].as_str().unwrap().to_string();
        assert_eq!(row["trust"].as_str().unwrap(), "channel");

        vault.contact_mark_verified(pubkey).await.unwrap();
        let list = vault.contacts_list().await.unwrap();
        let list: serde_json::Value = serde_json::from_str(&list).unwrap();
        assert_eq!(
            list["contacts"].as_array().unwrap()[0]["trust"]
                .as_str()
                .unwrap(),
            "verified"
        );

        // Removal closes the loop.
        let mine2 = vault.my_contact_card().await.unwrap();
        let mine2: serde_json::Value = serde_json::from_str(&mine2).unwrap();
        let pubkey2 = {
            let list = vault.contacts_list().await.unwrap();
            let list: serde_json::Value = serde_json::from_str(&list).unwrap();
            list["contacts"].as_array().unwrap()[0]["identity_signing_pubkey"]
                .as_str()
                .unwrap()
                .to_string()
        };
        vault.contact_remove(pubkey2).await.unwrap();
        let list = vault.contacts_list().await.unwrap();
        let list: serde_json::Value = serde_json::from_str(&list).unwrap();
        assert_eq!(list["contacts"].as_array().unwrap().len(), 0);
        let _ = mine2;
    }

    #[tokio::test]
    async fn outbox_roundtrip_via_ffi_never_exposes_content_key() {
        let tmp = tempfile::tempdir().unwrap();
        let owner_dir = tmp.path().join("owner");
        let recipient_dir = tmp.path().join("recipient");
        let outbox_dir = tmp.path().join("outbox");
        std::fs::create_dir_all(&owner_dir).unwrap();
        std::fs::create_dir_all(&recipient_dir).unwrap();

        let owner = create_vault(
            owner_dir.to_str().unwrap().to_string(),
            "pw".to_string(),
            "owner-dev".to_string(),
        )
        .await
        .unwrap();
        owner.unlock("pw".to_string()).await.unwrap();

        let recipient = create_vault(
            recipient_dir.to_str().unwrap().to_string(),
            "pw2".to_string(),
            "recipient-dev".to_string(),
        )
        .await
        .unwrap();
        recipient.unlock("pw2".to_string()).await.unwrap();

        let r_card: serde_json::Value =
            serde_json::from_str(&recipient.my_contact_card().await.unwrap()).unwrap();
        owner
            .contact_import_card(r_card["card"].as_str().unwrap().to_string())
            .await
            .unwrap();
        let contacts: serde_json::Value =
            serde_json::from_str(&owner.contacts_list().await.unwrap()).unwrap();
        let contact_pub = contacts["contacts"][0]["identity_signing_pubkey"]
            .as_str()
            .unwrap()
            .to_string();

        let payload = serde_json::json!({
            "name": "Outbox Secret",
            "kind": {"type": "login", "data": {
                "username": "alice",
                "password": "s3cr3t-outbox-pw",
                "uris": [],
                "totp_uri": null,
                "autofill_on_page_load": false,
                "password_revision_date": null,
                "favicon": null,
                "fido2_credentials": null
            }}
        })
        .to_string();
        let cipher_id = owner.add_cipher(payload).await.unwrap();
        let outbox_path = outbox_dir.to_str().unwrap().to_string();

        owner
            .outbox_publish(outbox_path.clone(), cipher_id.clone(), contact_pub.clone())
            .await
            .unwrap();

        let owner_list_raw = owner.outbox_list().await.unwrap();
        assert!(!owner_list_raw.contains("content_key_hex"));
        let owner_list: serde_json::Value = serde_json::from_str(&owner_list_raw).unwrap();
        assert_eq!(owner_list.as_array().unwrap().len(), 1);

        let link_raw = recipient.outbox_link(outbox_path.clone()).await.unwrap();
        assert!(!link_raw.contains("content_key_hex"));
        let link: serde_json::Value = serde_json::from_str(&link_raw).unwrap();
        let outbox_id = link["outbox_id"].as_str().unwrap().to_string();

        let links_raw = recipient.outbox_links().await.unwrap();
        assert!(!links_raw.contains("content_key_hex"));

        let overlap = owner
            .outbox_publish(
                owner_dir.to_str().unwrap().to_string(),
                cipher_id.clone(),
                contact_pub.clone(),
            )
            .await;
        assert!(overlap.is_err(), "outbox inside vault dir must fail");

        let entries_raw = recipient.outbox_entries(outbox_id.clone()).await.unwrap();
        assert!(!entries_raw.contains("s3cr3t-outbox-pw"));
        assert!(!entries_raw.contains("alice"));
        let entries: serde_json::Value = serde_json::from_str(&entries_raw).unwrap();
        assert_eq!(entries.as_array().unwrap().len(), 1);
        assert_eq!(entries[0]["name"].as_str(), Some("Outbox Secret"));

        let opened: serde_json::Value = serde_json::from_str(
            &recipient
                .outbox_read(outbox_id.clone(), cipher_id.clone())
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(opened["item"]["name"].as_str(), Some("Outbox Secret"));
        assert_eq!(
            opened["item"]["kind"]["data"]["password"].as_str(),
            Some("s3cr3t-outbox-pw")
        );

        let resync_raw = owner.outbox_resync().await.unwrap();
        let resync: serde_json::Value = serde_json::from_str(&resync_raw).unwrap();
        assert_eq!(resync.as_array().unwrap().len(), 1);

        owner
            .outbox_unpublish(outbox_path.clone(), cipher_id.clone())
            .await
            .unwrap();
        recipient.outbox_forget(outbox_id).await.unwrap();
        owner.outbox_revoke(outbox_path).await.unwrap();
        let after: serde_json::Value =
            serde_json::from_str(&owner.outbox_list().await.unwrap()).unwrap();
        assert_eq!(after.as_array().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn shared_reveal_opening_via_ffi() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let payload = serde_json::json!({
            "name": "GitHub",
            "kind": {"type": "login", "data": {
                "username": "esteban",
                "password": "hunter2",
                "uris": [],
                "totp_uri": null,
                "autofill_on_page_load": false,
                "password_revision_date": null,
                "favicon": null,
                "fido2_credentials": null
            }}
        })
        .to_string();
        let id = vault.add_cipher(payload).await.unwrap();

        // Guest reveals ride the opt-in door: enable guest sharing for this
        // personal vault before exporting (2026-10-03 default-off flip).
        vault
            .space_settings_set(None, None, Some(true), None, None, None, None)
            .await
            .unwrap();

        // Export a passphrase-guest reveal through the runtime state (the
        // export side is desktop-shaped; the open side is the new FFI).
        let exported = vault
            .state
            .spaces()
            .export_guest_reveal(&id, 4_102_444_800, false)
            .await
            .unwrap();
        let ex: serde_json::Value = serde_json::from_str(&exported).unwrap();
        let reveal_b64 = ex["reveal"].as_str().unwrap().to_string();
        let pass = ex["passphrase"].as_str().unwrap().to_string();

        // Guest open: vault-agnostic free function, wrong passphrase
        // rejected with the generic vault error, garbage refused cleanly.
        let opened = open_shared_guest(reveal_b64.clone(), pass).await.unwrap();
        let o: serde_json::Value = serde_json::from_str(&opened).unwrap();
        assert_eq!(o["item_name"].as_str(), Some("GitHub"));
        assert_eq!(o["password"].as_str(), Some("hunter2"));

        let wrong = open_shared_guest(reveal_b64.clone(), "not-it".to_string())
            .await
            .unwrap_err();
        assert!(matches!(wrong, BaluardError::Vault { .. }));

        let bad = open_shared_guest("not-base64!!".to_string(), "x".to_string())
            .await
            .unwrap_err();
        assert!(
            matches!(bad, BaluardError::InvalidInput { .. }),
            "bad b64 must be InvalidInput, got {bad:?}"
        );

        // The guest open is view-only: nothing landed in the vault.
        assert_eq!(vault.list_ciphers().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn autofill_query_matches_logins_and_never_leaks_passwords() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let login = |name: &str, username: &str, password: &str, uris: serde_json::Value| {
            serde_json::json!({
                "name": name,
                "kind": {"type": "login", "data": {
                    "username": username,
                    "password": password,
                    "uris": uris,
                    "totp_uri": null,
                    "autofill_on_page_load": false,
                    "password_revision_date": null,
                    "favicon": null,
                    "fido2_credentials": null
                }}
            })
            .to_string()
        };

        vault
            .add_cipher(login(
                "GitHub",
                "esteban",
                "gh-secret",
                serde_json::json!([{"uri": "https://github.com", "matchStrategy": "domain"}]),
            ))
            .await
            .unwrap();
        vault
            .add_cipher(login(
                "Gist",
                "esteban2",
                "gist-secret",
                serde_json::json!([{"uri": "https://gist.github.com", "matchStrategy": "host"}]),
            ))
            .await
            .unwrap();
        vault
            .add_cipher(login(
                "Unrelated",
                "x",
                "x-secret",
                serde_json::json!([{"uri": "https://other.example", "matchStrategy": "domain"}]),
            ))
            .await
            .unwrap();
        // Non-login cipher: card must never appear in autofill results.
        vault
            .add_cipher(
                serde_json::json!({
                    "name": "Bank card",
                    "kind": {"type": "card", "data": {
                        "cardholder_name": "Esteban",
                        "number": "4111111111111111",
                        "brand": "visa",
                        "exp_month": "12",
                        "exp_year": "2030",
                        "code": "123"
                    }}
                })
                .to_string(),
            )
            .await
            .unwrap();

        // Domain strategy: github.com matches subdomains too.
        let web = serde_json::from_str::<serde_json::Value>(
            &vault
                .autofill_query("https://gist.github.com/login".to_string())
                .await
                .unwrap(),
        )
        .unwrap();
        let names: Vec<&str> = web["matches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        assert!(
            names.contains(&"GitHub"),
            "domain strategy matches subdomain: {names:?}"
        );
        assert!(
            !names.contains(&"Unrelated"),
            "unrelated entry must not match"
        );

        // App target: package equality only. The suggest_app_logins
        // setting is on by default, so the app-to-web suggestion rides the
        // response; the explicit opt-out is exercised below in this test.
        let app = serde_json::from_str::<serde_json::Value>(
            &vault
                .autofill_query("androidapp://com.github.android".to_string())
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            app["matches"].as_array().unwrap().is_empty(),
            "web URIs must never match app targets: {app:?}"
        );
        let sug = app["app_suggestions"].as_array().unwrap();
        assert_eq!(
            sug.len(),
            1,
            "default settings suggest the matching site: {app:?}"
        );
        assert_eq!(sug[0]["domain"], "github.com");
        let sug_names: Vec<&str> = sug[0]["matches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        assert!(
            sug_names.contains(&"GitHub"),
            "suggestion carries the vault logins: {sug_names:?}"
        );
        assert!(
            !app.to_string().contains("gh-secret"),
            "password leaked in autofill app suggestions"
        );

        // Explicit off: the toggle silences the app-to-web pathway.
        vault
            .set_settings(r#"{"suggest_app_logins": false}"#.to_string())
            .await
            .unwrap();
        let app_off = serde_json::from_str::<serde_json::Value>(
            &vault
                .autofill_query("androidapp://com.github.android".to_string())
                .await
                .unwrap(),
        )
        .unwrap();
        assert!(
            app_off["matches"].as_array().unwrap().is_empty(),
            "opt-out must not turn suggestions into matches: {app_off:?}"
        );
        assert!(
            app_off["app_suggestions"].as_array().unwrap().is_empty(),
            "explicit opt-out must surface no suggestions: {app_off:?}"
        );

        // Secret-absence invariant: passwords never in autofill output.
        let raw = vault
            .autofill_query("https://github.com".to_string())
            .await
            .unwrap();
        assert!(
            !raw.contains("gh-secret"),
            "password leaked in autofill query"
        );
        assert!(!raw.contains("gist-secret"));
        assert!(
            !raw.contains("password"),
            "no password key in autofill output"
        );

        // Locked vault fails closed.
        vault.lock().await.unwrap();
        assert!(
            vault
                .autofill_query("https://github.com".to_string())
                .await
                .is_err()
        );
    }

    // H12: the refusal must be typed across the bridge so Kotlin never
    // string-matches English prose to classify it.
    #[tokio::test]
    async fn autofill_query_refuses_hardware_sealed_vaults_with_a_typed_error() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        // Shape-only marker: file_kind classifies the device key as
        // hardware-sealed without any chip involved.
        std::fs::write(
            tmp.path().join("meta/device-privkey.json"),
            "{\"type\":\"baluard-devkey-seal-v2-hw\"}",
        )
        .unwrap();

        match vault.autofill_query("https://github.com".to_string()).await {
            Err(BaluardError::SecurityKeyRequired) => {}
            Err(other) => panic!("expected the typed SecurityKeyRequired refusal, got {other:?}"),
            Ok(_) => panic!("hardware-sealed vault served autofill matches"),
        }
    }

    #[tokio::test]
    async fn autofill_app_to_web_trust_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pw".to_string(), "dev".to_string())
            .await
            .unwrap();
        vault.unlock("pw".to_string()).await.unwrap();

        let login = |name: &str, username: &str, password: &str, uris: serde_json::Value| {
            serde_json::json!({
                "name": name,
                "kind": {"type": "login", "data": {
                    "username": username,
                    "password": password,
                    "uris": uris,
                    "totp_uri": null,
                    "autofill_on_page_load": false,
                    "password_revision_date": null,
                    "favicon": null,
                    "fido2_credentials": null
                }}
            })
            .to_string()
        };
        vault
            .add_cipher(login(
                "MyBank",
                "esteban",
                "bank-secret",
                serde_json::json!([{"uri": "https://login.mybank.com", "matchStrategy": "domain"}]),
            ))
            .await
            .unwrap();

        // Suggestion semantics on this fixture: the explicit-on setting
        // surfaces the untrusted candidate as a suggestion, never as a
        // match.
        vault
            .set_settings(r#"{"suggest_app_logins": true}"#.to_string())
            .await
            .unwrap();
        let parse = |raw: String| serde_json::from_str::<serde_json::Value>(&raw).unwrap();
        let q = parse(
            vault
                .autofill_query("androidapp://com.mybank.app".to_string())
                .await
                .unwrap(),
        );
        assert!(q["matches"].as_array().unwrap().is_empty());
        let sug = q["app_suggestions"].as_array().unwrap();
        assert_eq!(sug.len(), 1, "one candidate with matching entries: {q:?}");
        assert_eq!(sug[0]["domain"], "mybank.com");
        assert_eq!(sug[0]["matches"].as_array().unwrap().len(), 1);

        // A lookalike package derives the same candidate but has its own
        // (empty) trust scope: it can never inherit another app's trust.
        let lookalike = parse(
            vault
                .autofill_query("androidapp://com.mybank.evil".to_string())
                .await
                .unwrap(),
        );
        assert!(lookalike["matches"].as_array().unwrap().is_empty());

        // Reject: the pairing never surfaces again.
        vault
            .autofill_app_reject("com.mybank.app".to_string(), "mybank.com".to_string())
            .await
            .unwrap();
        let q = parse(
            vault
                .autofill_query("androidapp://com.mybank.app".to_string())
                .await
                .unwrap(),
        );
        assert!(q["app_suggestions"].as_array().unwrap().is_empty());

        // Trust (overrides the rejection): web entries flow into matches.
        vault
            .autofill_app_trust("com.mybank.app".to_string(), "mybank.com".to_string())
            .await
            .unwrap();
        let q = parse(
            vault
                .autofill_query("androidapp://com.mybank.app".to_string())
                .await
                .unwrap(),
        );
        let names: Vec<&str> = q["matches"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v["name"].as_str())
            .collect();
        assert_eq!(names, vec!["MyBank"], "trusted pair fills: {q:?}");
        assert!(q["app_suggestions"].as_array().unwrap().is_empty());

        // Trust is scoped per package: the lookalike never gets matches.
        // It still sees the SUGGESTION (same candidate heuristic) — that is
        // by design: the picker banner + explicit consent is the gate, and
        // its trust decision is recorded separately from the real app's.
        let lookalike = parse(
            vault
                .autofill_query("androidapp://com.mybank.evil".to_string())
                .await
                .unwrap(),
        );
        assert!(lookalike["matches"].as_array().unwrap().is_empty());
        let lsug = lookalike["app_suggestions"].as_array().unwrap();
        assert_eq!(lsug.len(), 1);
        assert_eq!(lsug[0]["domain"], "mybank.com");

        // Trust list survives a settings round-trip (git-synced payload).
        let s = serde_json::from_str::<serde_json::Value>(&vault.get_settings().await.unwrap())
            .unwrap();
        assert_eq!(s["trusted_app_packages"][0]["domain"], "mybank.com");
        assert_eq!(s["trusted_app_packages"][0]["package"], "com.mybank.app");

        // Invalid domain folds fail closed.
        assert!(
            vault
                .autofill_app_trust("com.x".to_string(), "not a host".to_string())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn create_vault_with_recovery_returns_phrase_and_derive_kek_for_vault_works() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let pw = "master-pass-123".to_string();

        let res = create_vault_with_recovery(
            path.clone(),
            Some("Work Items".to_string()),
            pw.clone(),
            "device-rec".to_string(),
            false,
        )
        .await
        .unwrap();
        assert_eq!(res.recovery_phrase.phrase.split_whitespace().count(), 24);
        // The adopted handle arrives UNLOCKED: the two-phone org journey
        // caught mobile-created vaults being FFI-locked at birth (the UI
        // believed the session unlocked while every gated call refused).
        assert!(
            res.vault.is_unlocked().await,
            "created vault must be unlocked"
        );
        // Display name rides the marker slug so the switcher renders the
        // vault's name, not the machine directory.
        let marker = std::fs::read_to_string(tmp.path().join(".baluard")).unwrap();
        assert!(marker.contains("baluard-work-items"), "marker: {marker}");

        // Derive KEK using vault's on-disk params (2.2 fix)
        let kek = derive_kek_for_vault(path, pw).await.unwrap();
        assert_eq!(kek.len(), 32);

        // KEK unlocks the vault via unlock_with_kek
        res.vault.unlock_with_kek(kek).await.unwrap();
        assert!(res.vault.is_unlocked().await);
    }

    #[tokio::test]
    async fn create_vault_blank_display_name_defaults_to_personal() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        create_vault_with_recovery(
            path,
            Some("   ".to_string()),
            "master-pass-123".to_string(),
            "device-rec".to_string(),
            false,
        )
        .await
        .unwrap();
        let marker = std::fs::read_to_string(tmp.path().join(".baluard")).unwrap();
        assert!(marker.contains("baluard-personal"), "marker: {marker}");
    }

    #[tokio::test]
    async fn create_family_vault_carries_kit_phrase_once() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let res = create_vault_with_recovery(
            path.clone(),
            Some("Familia".to_string()),
            "master-pass-123".to_string(),
            "device-rec".to_string(),
            true,
        )
        .await
        .unwrap();
        // One phrase per vault: the ceremony phrase IS the kit phrase, so
        // creation surfaces no separate kit phrase.
        assert!(res.kit_phrase.is_none(), "ceremony phrase is the kit");
        let kit = baluard_core::vault::recovery_kit::recover_root_from_kit(
            std::path::Path::new(&path),
            uuid::Uuid::parse_str(&res.vault.vault_id().await.unwrap()).unwrap(),
            &res.recovery_phrase.phrase,
        )
        .expect("the ceremony phrase must unwrap the kit");
        assert!(!kit.as_bytes().iter().all(|b| *b == 0));
        // Purpose stamped plaintext so classification works before unlock.
        let purpose = std::fs::read_to_string(tmp.path().join("meta/settings-pub.json")).unwrap();
        assert!(purpose.contains("family"), "purpose: {purpose}");
    }

    #[tokio::test]
    async fn mobile_vault_folder_tag_settings_generator_history_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let vault = create_vault(path, "pass123".to_string(), "test-dev".to_string())
            .await
            .unwrap();
        vault.unlock("pass123".to_string()).await.unwrap();

        // Folders
        assert_eq!(vault.list_folders().await.unwrap(), "[]");
        let f_id = vault
            .create_folder(r#"{"name": "Work"}"#.to_string())
            .await
            .unwrap();
        assert!(!f_id.is_empty(), "create_folder returns folder UUID");
        let folders = vault.list_folders().await.unwrap();
        assert!(folders.contains("Work"));

        // Tags
        assert_eq!(vault.list_tags().await.unwrap(), "[]");
        vault.create_tag("important".to_string()).await.unwrap();
        let tags = vault.list_tags().await.unwrap();
        assert!(tags.contains("important"));

        // Settings
        let settings = vault.get_settings().await.unwrap();
        assert!(settings.contains("theme") || settings.contains("system"));

        // Generator History
        assert_eq!(vault.generator_history_list().await.unwrap(), "[]");
        vault
            .generator_history_add(r#"{"value": "secret_pass_123"}"#.to_string())
            .await
            .unwrap();
        let hist = vault.generator_history_list().await.unwrap();
        assert!(hist.contains("secret_pass_123"));
        vault.generator_history_clear().await.unwrap();
        assert_eq!(vault.generator_history_list().await.unwrap(), "[]");
    }

    #[tokio::test]
    async fn standalone_requests_and_wrong_password_surface() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v").to_string_lossy().into_owned();
        let vault = create_vault(path, "pass123".to_string(), "Standalone Test".to_string())
            .await
            .unwrap();
        vault.unlock("pass123".to_string()).await.unwrap();

        // Without a configured `origin` remote, standalone_requests reports the missing remote cleanly.
        let err = vault.standalone_requests().await.unwrap_err();
        assert!(matches!(err, BaluardError::Vault { .. }));

        // Master password verification runs before touching the remote and maps to WrongPassword.
        let err = vault
            .approve_standalone("ABCD-EFGH".to_string(), "wrong".to_string())
            .await
            .unwrap_err();
        assert!(matches!(err, BaluardError::WrongPassword));
    }
}
