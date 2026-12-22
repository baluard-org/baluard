//! Vault handle: locked/unlocked session state.
//!
//! The VaultHandle is the primary interface for vault operations.
//! Locked: can list cipher metadata (filenames, envelope headers).
//! Unlocked: can decrypt ciphers, add/update/delete with proper key material.

use std::collections::HashMap;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Owner-only file mode on unix. Windows has no mode bits: the vault lives
/// under the user profile, whose inherited ACLs already exclude other
/// accounts, so the hardening is a no-op there.
#[cfg(unix)]
pub(crate) fn set_owner_only(path: &Path) -> std::io::Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

#[cfg(windows)]
pub(crate) fn set_owner_only(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

use uuid::Uuid;

use crate::crypto::hkdf_derive;
use crate::crypto::hpke_wrap;
use crate::crypto::kdf;
use crate::device_manager::DeviceManager;
use crate::devices::DeviceRegistry;
use crate::error::{BaluardError, CryptoError, VaultError};
use crate::keys::hierarchy::{ItemKey, RootKey};
use crate::types::KdfParams;
use crate::vault::ciphers::{CipherDomain, CiphersView};

use zeroize::Zeroize;
use zeroize::Zeroizing;

pub use super::ciphers::{CipherRead, EmptyReport, LockedCipherInfo};

/// Vault session state.
pub struct VaultHandle {
    /// Path to the vault directory on disk.
    pub path: PathBuf,
    /// Vault ID (set at creation, loaded from metadata).
    pub vault_id: Uuid,
    /// KDF parameters (loaded from meta/kdf-params.json).
    pub kdf_params: KdfParams,
    /// Device registry (loaded from meta/devices.json).
    /// Kept for backward compat; DeviceManager is the authoritative owner.
    pub registry: DeviceRegistry,
    /// Current device ID.
    pub device_id: Uuid,
    /// Device lifecycle coordinator (MISS-2).
    /// Loaded on open, manages epoch state, enrollment, and rotation.
    pub device_manager: DeviceManager,
    /// The (kind, params digest) whose quorum THIS handle already
    /// satisfied via a precheck, consumed by the op that follows.
    /// Bridges the runtime's strike-ordering precheck to member_remove's
    /// internal re-validation so the gate runs exactly once per chain.
    /// Mutex (not RefCell) so VaultState stays Sync across the spawned
    /// sync tasks.
    pub quorum_satisfied: std::sync::Mutex<Option<(String, String)>>,
    /// Session state.
    pub state: VaultState,
}

/// Vault lock state with key material.
// large_enum_variant: UnlockedState legitimately carries ~200 B of key
// material (RootKey, SGK, session/sync keys); boxing would add indirection
// on every access for no real gain.
#[allow(clippy::large_enum_variant)]
pub enum VaultState {
    /// Vault is locked. No key material in memory.
    Locked,
    /// Vault is unlocked. Root Key and session keys available.
    Unlocked(UnlockedState),
}

/// Key material held while vault is unlocked.
///
/// S3-7b: `root_key` and `space_group_key` are `None` on member devices
/// of a flipped (team-shape) vault. Members hold only the SMK (from
/// their identity-keyed space.wrap) and the meta IKM expanded from it;
/// every Root-Key/SGK-consuming operation refuses via [`Self::root`]
/// / [`Self::sgk`] instead of silently using absent material.
pub struct UnlockedState {
    /// Root Key (512-bit, per-epoch). `None` for team members.
    pub root_key: Option<RootKey>,
    /// Space Group Key (256-bit, per-space). DESIGN-3: intermediate layer.
    /// Derived from RootKey for single-user; random for multi-user/org.
    /// `None` for team members.
    pub space_group_key: Option<crate::keys::hierarchy::SpaceGroupKey>,
    /// S3-7b: the Space Meta Key, when the vault carries one (flipped
    /// admin: from the sealed store; member: from the identity wrap).
    pub smk: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// Session Key (for local cache encryption).
    pub session_key: zeroize::Zeroizing<[u8; 32]>,
    /// Sync-Only Key (for locked background sync).
    pub sync_key: zeroize::Zeroizing<[u8; 32]>,
    /// Cached Item Keys: cipher_id → ItemKey.
    /// Loaded on-demand, cached for performance.
    pub item_keys: HashMap<Uuid, ItemKey>,
    /// Device-privkey seal subkey (C1): HKDF(KEK, "baluard-devkey-v1").
    /// Lets post-unlock consumers (sync signing, password change) open the
    /// sealed `meta/device-privkey.json` without keeping the KEK resident.
    pub devkey_seal: zeroize::Zeroizing<[u8; 32]>,
    /// Current key epoch (read from RK canary or envelope).
    pub current_epoch: u64,
    /// P1a: the per-human identity (cached unsealed while unlocked).
    /// `None` until loaded (keystore/fallback) or when unavailable.
    pub identity: Option<crate::vault::identity::IdentityKeys>,
    /// P1a: the identity sealing wrap key (keystore-held random key or the
    /// warned passphrase-derived fallback). Cached at unlock so
    /// `rotate_identity` can re-seal. Zeroized on lock/drop.
    pub identity_wrap_key: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// C1 review fix: on an hw-sealed device the identity artifacts bind
    /// to a key derived from the hw content key, so the bare KEK subkey
    /// cannot open them. `Some` whenever the unlock opened an hw-sealed
    /// device file; takes precedence over `identity_wrap_key`.
    pub identity_hw_key: Option<zeroize::Zeroizing<[u8; 32]>>,
}

impl UnlockedState {
    /// Root Key access. Refuses on team-member devices, which hold none.
    pub fn root(&self) -> Result<&RootKey, BaluardError> {
        self.root_key.as_ref().ok_or_else(|| {
            VaultError::InvalidOperation(
                "this operation requires a managing device (team members hold no Root Key)".into(),
            )
            .into()
        })
    }

    /// Space Group Key access. Refuses on team-member devices.
    pub fn sgk(&self) -> Result<&crate::keys::hierarchy::SpaceGroupKey, BaluardError> {
        self.space_group_key.as_ref().ok_or_else(|| {
            VaultError::InvalidOperation(
                "this operation requires a managing device (team members hold no group key)".into(),
            )
            .into()
        })
    }

    /// S3-7b: the IKM every member-visible meta derivation consumes:
    /// HKDF(SMK) post-flip, the live Root Key bytes pre-flip. Computed
    /// per call so a rotation that swaps the Root Key (pre-flip) never
    /// leaves a stale derivation input behind.
    pub fn meta_ikm(&self) -> zeroize::Zeroizing<[u8; 64]> {
        match (&self.smk, &self.root_key) {
            (Some(smk), _) => crate::crypto::hkdf_derive::meta_root_from_smk(smk),
            (None, Some(rk)) => zeroize::Zeroizing::new(*rk.as_bytes()),
            // Unreachable (locked handles never expose UnlockedState);
            // a zeroed IKM fails every read closed instead of panicking.
            (None, None) => zeroize::Zeroizing::new([0u8; 64]),
        }
    }

    /// Whether this device holds the Root Key (admin/founding device).
    pub fn holds_root(&self) -> bool {
        self.root_key.is_some()
    }
}

impl Drop for UnlockedState {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(mut k) = self.root_key.take() {
            k.zeroize();
        }
        if let Some(mut k) = self.space_group_key.take() {
            k.zeroize();
        }
        self.session_key.zeroize();
        self.sync_key.zeroize();
        // The devkey seal decrypts the device private key; it is a key
        // exactly like the session/sync keys above.
        self.devkey_seal.zeroize();
        if let Some(mut k) = self.identity_wrap_key.take() {
            k.zeroize();
        }
    }
}

pub use super::key_lifecycle::{
    MasterDerivationPair, PQ_MIXED_FLEET_GRACE_SECS, PqEpochRotationReport, PqFleetStatus,
};

impl VaultHandle {
    pub fn ciphers(&self) -> super::ciphers::CiphersView<'_> {
        super::ciphers::CiphersView(self)
    }

    pub fn ciphers_mut(&mut self) -> super::ciphers::CiphersMut<'_> {
        super::ciphers::CiphersMut(self)
    }

    pub fn spaces(&self) -> super::space_access::SpaceAccessView<'_> {
        super::space_access::SpaceAccessView(self)
    }

    pub fn spaces_mut(&mut self) -> super::space_access::SpaceAccessMut<'_> {
        super::space_access::SpaceAccessMut(self)
    }

    pub fn peers(&self) -> super::peer_exchange::PeerExchangeView<'_> {
        super::peer_exchange::PeerExchangeView(self)
    }

    pub fn peers_mut(&mut self) -> super::peer_exchange::PeerExchangeMut<'_> {
        super::peer_exchange::PeerExchangeMut(self)
    }

    pub fn keys(&self) -> super::key_lifecycle::KeyLifecycleView<'_> {
        super::key_lifecycle::KeyLifecycleView(self)
    }

    pub fn keys_mut(&mut self) -> super::key_lifecycle::KeyLifecycleMut<'_> {
        super::key_lifecycle::KeyLifecycleMut(self)
    }

    /// Open a vault from disk (locked state).
    /// Reads metadata files but does NOT decrypt anything.
    pub fn open(path: &Path) -> Result<Self, BaluardError> {
        let kdf_path = path.join("meta/kdf-params.json");
        if !kdf_path.exists() {
            return Err(VaultError::NotInitialized.into());
        }

        let kdf_json = std::fs::read_to_string(&kdf_path)
            .map_err(|e| VaultError::Metadata(format!("reading kdf params: {e}")))?;
        let kdf_params = kdf::parse_kdf_params(&kdf_json)?;

        let registry_path = path.join("meta/devices.json");
        let registry = if registry_path.exists() {
            let reg_json = std::fs::read_to_string(&registry_path)
                .map_err(|e| VaultError::Metadata(format!("reading devices: {e}")))?;
            serde_json::from_str(&reg_json)
                .map_err(|e| VaultError::Corrupt(format!("devices: {e}")))?
        } else {
            DeviceRegistry::new()
        };

        // Find our device ID from the keywrap files
        let device_id = Self::find_device_id(path)?;

        // Derive vault_id deterministically from KDF salt (stable, unique per vault).
        // No meta file needed: same salt always produces the same UUID.
        let vault_id = Self::resolve_vault_id(&kdf_params);

        // MISS-2: Load DeviceManager from vault directory
        let mut device_manager = if DeviceManager::vault_files_exist(path) {
            DeviceManager::load_from_vault(path)?
        } else {
            let mut dm = DeviceManager::new();
            dm.set_vault_path(path);
            dm.epoch
                .activate()
                .map_err(|e| BaluardError::from(crate::error::KeyError::InvalidEpochState(e)))?;
            dm
        };
        // Ensure epoch is ACTIVE for existing vaults (may be CREATED after load)
        if device_manager.epoch_state() == crate::keys::epoch::EpochState::Created {
            device_manager
                .epoch
                .activate()
                .map_err(|e| BaluardError::from(crate::error::KeyError::InvalidEpochState(e)))?;
        }

        // B-1 fix: reconcile an interrupted root-key rotation.
        //
        // `rotate_root_key` writes staged .tmp files then renames them in
        // order (ciphers -> canary -> keywrap, keywrap being the point of no
        // return). The RAII RotationGuard sweeps .tmp on drop if the function
        // unwinds, but a hard process kill leaves the marker + leftover .tmp
        // behind. We cannot finish a half-applied rotation here (no new
        // RootKey), so the safe reconciliation is: sweep any staged .tmp
        // files so the next rotation starts clean, and surface the marker
        // loudly so the user knows the vault may be in a mixed-epoch state.
        //
        // The marker only exists for the brief rotation window; if it
        // survives to here the rotation did not commit cleanly.
        let pending_marker = path.join("meta/.rotation-pending");
        if pending_marker.exists() {
            eprintln!(
                "WARNING: vault at {} has a leftover .rotation-pending marker; \
                 a root-key rotation did not complete cleanly. Sweeping staged files.",
                path.display()
            );
            for dir_name in &["meta", "meta/keywrap"] {
                remove_tmp_files(&path.join(dir_name));
            }
            // S3-7c review F9: collection-scoped ciphers stage into
            // ciphers/<dir>/ and trash/<dir>/ — the sweep must recurse.
            remove_tmp_files_recursive(&path.join("ciphers"));
            remove_tmp_files_recursive(&path.join("trash"));
            remove_tmp_files_recursive(&path.join("entries"));
            // Leave the marker in place: a sweep is not a successful commit,
            // and the epoch state below may still need operator attention.
        }

        // H3 fix: rollback detection on vault open. Trash envelopes count
        // as present (a trashed object is not a rollback); checkpoints for
        // objects absent everywhere are stale bookkeeping and heal here.
        if let Ok(mut manifest) = crate::integrity::IntegrityManifest::load(path) {
            let rollbacks = scan_and_heal_integrity(path, &mut manifest);
            if !rollbacks.is_empty() {
                eprintln!(
                    "WARNING: rollback detected! {} object(s) have lower sequence numbers than expected:",
                    rollbacks.len()
                );
                for rb in &rollbacks {
                    eprintln!(
                        "  - {} expected_seq={} actual_seq={}",
                        rb.object_id, rb.expected_seq, rb.actual_seq
                    );
                }
            }
        }

        Ok(VaultHandle {
            path: path.to_path_buf(),
            vault_id,
            kdf_params,
            registry,
            device_id,
            device_manager,
            state: VaultState::Locked,
            quorum_satisfied: std::sync::Mutex::new(None),
        })
    }

    /// Unlock the vault with the master password.
    ///
    /// Flow:
    /// 1. Derive KEK from password + KDF params
    /// 2. Read our device's keywrap file
    /// 3. HPKE-decapsulate Root Key using device X25519 private key
    ///
    /// Note: In CLI mode, the device X25519 private key is stored in the
    /// keywrap JSON for simplicity. In production, this lives in OS keystore.
    pub fn unlock(&mut self, master_password: &str) -> Result<(), BaluardError> {
        crate::vault::min_version::check_vault(&self.path)?;
        // Step 0: Rate limit check
        self.check_attempt_rate_limit()?;

        // S1a-2: member devices unlock with their own password material
        // (device-local meta/member-unlock.json); the vault-level KDF
        // params and kek-canary belong to the founding device's password.
        if let Some(member) = crate::vault::members::load_member_unlock(&self.path, self.device_id)?
        {
            let kek = kdf::derive_kek(master_password, &member.kdf_params)?;
            let canary = hex::decode(&member.kek_canary)
                .map_err(|_| VaultError::Corrupt("member canary".into()))?;
            let devkey_seal_m = hkdf_derive::derive_devkey_seal_key(&kek)?;
            // Failed attempts record against the same counter as the
            // master-password path: brute-force protection applies to
            // member passwords too.
            let result = self.unlock_with_member_canary(&kek, canary);
            if result.is_ok() {
                // Best-effort: the unlock already succeeded, so a stuck
                // counter file is a hygiene loss, not a failed unlock.
                if let Err(e) = self.clear_failed_attempts() {
                    eprintln!("warning: could not clear the failed-attempt counter: {e}");
                }
                // S1a-4: member devices can rotate their identity too —
                // expose the wrap key to rotate_identity. On an hw-sealed
                // device the unlock tail already bound the identity to the
                // hw content key; do not clobber that with the bare
                // password subkey (C1 review fix).
                let hw_bound =
                    matches!(&self.state, VaultState::Unlocked(u) if u.identity_hw_key.is_some());
                if !hw_bound {
                    if let VaultState::Unlocked(u) = &mut self.state {
                        u.identity_wrap_key = Some(devkey_seal_m.clone());
                    }
                    // S1a-3: open the member's own identity (sealed under
                    // their devkey seal) into the unlocked state so
                    // contact-card signing works on member devices too.
                    if let Some(sealed_hex) = member.identity_seed_sealed.as_deref()
                        && let Ok(sealed) = hex::decode(sealed_hex)
                    {
                        match crate::vault::identity::open_identity(&devkey_seal_m, &sealed) {
                            Ok(keys) => self.unlocked_mut().identity = Some(keys),
                            // Non-fatal: unlock succeeds; contact-card
                            // signing is unavailable until the identity
                            // is restored.
                            Err(e) => {
                                eprintln!("warning: could not restore member identity: {e}")
                            }
                        }
                    }
                }
                return Ok(());
            }
            // Only a canary rejection is a credential guess; hardware
            // outcomes prove the password, and stale-keywrap/unpaired
            // metadata failures are not the user's input.
            let err = result.err().unwrap();
            clear_cached_device_signing_key(&self.path, self.device_id);
            if crate::error::is_password_failure(&err) {
                let _ = self.record_failed_attempt();
            }
            return Err(err);
        }

        // Step 1: Derive KEK (expensive Argon2id)
        let kek = kdf::derive_kek(master_password, &self.kdf_params)?;

        // Steps 2-8: shared unlock tail. For the master-password path a
        // failed canary/keywrap verification MUST record a failed attempt so
        // the on-disk attempt counter advances (brute-force protection).
        match self.unlock_with_kek(&kek) {
            Ok(()) => {
                // Best-effort: the unlock already succeeded, so a stuck
                // counter file is a hygiene loss, not a failed unlock.
                if let Err(e) = self.clear_failed_attempts() {
                    eprintln!("warning: could not clear the failed-attempt counter: {e}");
                }
                // P1a: the master password is available only on THIS path —
                // use it for the warned passphrase-fallback identity seal
                // (keystore mode already cached inside unlock_with_kek).
                self.load_identity_cache(Some(master_password));
                Ok(())
            }
            Err(e) => {
                clear_cached_device_signing_key(&self.path, self.device_id);
                // Only a canary rejection is a credential guess.
                if crate::error::is_password_failure(&e) {
                    let _ = self.record_failed_attempt();
                }
                Err(e)
            }
        }
    }

    /// P1a: load the cached identity from `meta/identity.enc`.
    ///
    /// Sealing-key resolution by mode (from `meta/identity-meta.json`):
    /// - keystore: the wrapping key lives in the OS keystore — loads with or
    ///   without a password.
    /// - passphrase: Argon2id over the master password with the dedicated
    ///   identity salt — requires `master_password` (None on the PIN/quick
    ///   unlock path: identity stays sealed until a full unlock; WARNED
    ///   downgrade mode, see the module docs in vault/identity.rs).
    ///
    /// Failures are logged, never fatal: the identity is optional for every
    /// pre-Space feature, and a corrupt identity must not block vault use.
    fn load_identity_cache(&mut self, master_password: Option<&str>) {
        let meta_path = self.path.join("meta/identity-meta.json");
        let Ok(data) = std::fs::read_to_string(&meta_path) else {
            return; // pre-P1a vault: no identity
        };
        let Ok(meta) = serde_json::from_str::<serde_json::Value>(&data) else {
            eprintln!("warning: meta/identity-meta.json is corrupt; identity unavailable");
            return;
        };
        let mode = meta["mode"].as_str().unwrap_or("");

        // S1a-4: prefer the member-scoped sealed identity when this device
        // is a bound member — identity rotation writes there; the legacy
        // meta/identity.enc path remains for founder/legacy vaults.
        let identity_path =
            match crate::vault::members::member_id_for_device(&self.path, self.device_id).map(|m| {
                self.path
                    .join(crate::vault::members::MEMBERS_DIR)
                    .join(m.to_string())
                    .join("identity.enc")
            }) {
                Some(p) if p.exists() => p,
                _ => self.path.join("meta/identity.enc"),
            };
        let Some(sealed) = std::fs::read(&identity_path).ok() else {
            return;
        };
        // C1 review fix: on an hw-sealed device the identity binds to the
        // hw content key; the keystore/passphrase key is only the fallback
        // and the heal source for artifacts sealed before the fix. The hw
        // attempt runs FIRST so quick unlocks (no master password) still
        // load a healed identity.
        let hw_key = match &self.state {
            VaultState::Unlocked(u) => u.identity_hw_key.clone(),
            VaultState::Locked => None,
        };
        let mut opened: Option<(
            crate::vault::identity::IdentityKeys,
            zeroize::Zeroizing<[u8; 32]>,
        )> = None;
        if let Some(ik) = &hw_key
            && let Ok(keys) = crate::vault::identity::open_identity(ik, &sealed)
        {
            opened = Some((keys, ik.clone()));
        }
        if opened.is_none() {
            let wrap_key: Option<zeroize::Zeroizing<[u8; 32]>> = match mode {
                "keystore" => {
                    let key_name = meta["keystore_key"].as_str().unwrap_or("");
                    let keystore = crate::vault::creation::get_global_keystore();
                    let bytes = keystore.and_then(|ks| ks.get_secret(key_name).ok());
                    bytes
                        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                        .map(zeroize::Zeroizing::new)
                }
                "passphrase" => {
                    let Some(pw) = master_password else {
                        return; // quick-unlock path: identity stays sealed
                    };
                    let Some(params) = Self::identity_passphrase_params(&meta) else {
                        return;
                    };
                    kdf::derive_kek(pw, &params).ok()
                }
                _ => None,
            };
            let Some(wrap_key) = wrap_key else {
                return;
            };
            if let Ok(keys) = crate::vault::identity::open_identity(&wrap_key, &sealed) {
                if let Some(ik) = &hw_key {
                    match crate::vault::identity::seal_identity(ik, &keys) {
                        Ok(resealed) => {
                            if let Err(e) = super::write_vault_file(&identity_path, &resealed) {
                                eprintln!(
                                    "warning: could not re-seal the identity under the security-key binding: {e}"
                                );
                            }
                        }
                        Err(e) => eprintln!("warning: identity re-seal failed: {e}"),
                    }
                    opened = Some((keys, ik.clone()));
                } else {
                    let effective = self
                        .migrate_passphrase_identity(
                            &meta,
                            &meta_path,
                            &identity_path,
                            &keys,
                            &wrap_key,
                        )
                        .unwrap_or_else(|| wrap_key.clone());
                    opened = Some((keys, effective));
                }
            } else if mode == "keystore" {
                // Keystore mode with a missed keyring entry (reset
                // keyring, fresh OS profile): the passphrase-sealed
                // device-local fallback copy restores the identity for
                // this device, and the synced blob is re-keyed under
                // this device's own key so the repository never
                // carries a passphrase-openable identity.
                if let Some(pw) = master_password
                    && let Some(params) = Self::identity_passphrase_params(&meta)
                    && let Ok(local_sealed) =
                        std::fs::read(self.path.join("meta/identity-local.enc"))
                    && let Ok(local_key) = kdf::derive_kek(pw, &params)
                    && let Ok(keys) =
                        crate::vault::identity::open_identity(&local_key, &local_sealed)
                {
                    // The re-keyed synced blob must not carry the
                    // passphrase key into the session: a rotation on
                    // such a session would re-publish a
                    // passphrase-openable identity. On re-key failure
                    // skip the identity for this session (kit recovery
                    // covers it); the blob stays sealed under the lost
                    // key until a later unlock retries.
                    let effective = match &hw_key {
                        Some(ik) => {
                            if let Ok(resealed) = crate::vault::identity::seal_identity(ik, &keys) {
                                let _ = super::write_vault_file(&identity_path, &resealed);
                            }
                            Some(ik.clone())
                        }
                        None => {
                            let mut fresh = [0u8; 32];
                            if getrandom::fill(&mut fresh).is_ok()
                                && let Some(ks) = crate::vault::creation::get_global_keystore()
                                && let Some(key_name) =
                                    meta["keystore_key"].as_str().filter(|s| !s.is_empty())
                                && ks.store_secret(key_name, &fresh).is_ok()
                                && matches!(ks.get_secret(key_name), Ok(ref b) if b.as_slice() == fresh)
                                && let Ok(resealed) = crate::vault::identity::seal_identity(
                                    &zeroize::Zeroizing::new(fresh),
                                    &keys,
                                )
                                && super::write_vault_file(&identity_path, &resealed).is_ok()
                            {
                                Some(zeroize::Zeroizing::new(fresh))
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(effective) = effective {
                        opened = Some((keys, effective));
                    }
                }
            }
        }
        if opened.is_none()
            // BL0126 review B: heal the torn migration state where the
            // file is already keystore-sealed but the meta still says
            // passphrase (crash between the two writes).
            && let Some(ks) = crate::vault::creation::get_global_keystore()
            && let Some(key_name) = meta["keystore_key"].as_str().filter(|s| !s.is_empty())
            && let Ok(bytes) = ks.get_secret(key_name)
            && let Ok(wk) = <[u8; 32]>::try_from(bytes.as_slice()).map(zeroize::Zeroizing::new)
            && let Ok(keys) = crate::vault::identity::open_identity(&wk, &sealed)
        {
            opened = Some((keys, wk));
        }
        match opened {
            Some((keys, effective_key)) => {
                if let VaultState::Unlocked(u) = &mut self.state {
                    u.identity = Some(keys);
                    u.identity_wrap_key = Some(effective_key);
                }
            }
            None => {
                eprintln!("warning: failed to open sealed identity");
            }
        }
    }

    /// P1a: the cached identity (`None` until loaded — see
    /// `load_identity_cache`). Consumers in S1a+ (contact cards, Space
    /// keywraps) treat `None` as "identity unavailable on this device".
    pub fn identity(&self) -> Option<&crate::vault::identity::IdentityKeys> {
        match &self.state {
            VaultState::Unlocked(u) => u.identity.as_ref(),
            VaultState::Locked => None,
        }
    }

    /// BL0126: a passphrase-sealed identity in the synced repository is
    /// an offline master-password oracle for anyone holding a clone.
    /// This unlock just proved the password, so re-seal the same seed
    /// under a fresh OS-keystore key, flip the meta, and write a
    /// device-local passphrase fallback copy; the next admin-side sync
    /// stops publishing an openable blob. Ordering keeps every crash
    /// window recoverable: the keystore secret is stored and read back
    /// before any file changes, the fallback and the file are
    /// rewritten (atomic) before the meta, and a meta failure restores
    /// the passphrase seal. Skipped on hosts without a keystore, on
    /// multi-device vaults (`identity_migration_allowed`) and when the
    /// keystore entry already exists; failures keep the passphrase
    /// mode (best-effort, never fatal). Returns the new wrap key so
    /// the session does not keep a stale passphrase key that would
    /// break the next identity rotation.
    fn migrate_passphrase_identity(
        &self,
        meta: &serde_json::Value,
        meta_path: &std::path::Path,
        identity_path: &std::path::Path,
        keys: &crate::vault::identity::IdentityKeys,
        old_wrap_key: &zeroize::Zeroizing<[u8; 32]>,
    ) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        if meta["mode"].as_str() != Some("passphrase") {
            return None;
        }
        let ks = crate::vault::creation::get_global_keystore()?;
        let key_name = meta["keystore_key"].as_str()?;
        if key_name.is_empty() || !self.identity_migration_allowed() {
            return None;
        }
        // A live entry means another clone or an earlier migration on
        // this OS user already owns this key name; overwriting it
        // would break that copy.
        if ks.get_secret(key_name).is_ok() {
            return None;
        }
        let mut fresh = [0u8; 32];
        if getrandom::fill(&mut fresh).is_err() {
            return None;
        }
        let fresh = zeroize::Zeroizing::new(fresh);
        // Durability before anything on disk changes: a store that
        // cannot be read back (non-persistent keyring mock) would
        // strand the identity in a file no key opens.
        if ks.store_secret(key_name, fresh.as_slice()).is_err() {
            return None;
        }
        match ks.get_secret(key_name) {
            Ok(read_back) if read_back.as_slice() == fresh.as_slice() => {}
            _ => return None,
        }
        // Device-local passphrase fallback: the synced blob stops
        // opening for the master password, but THIS device keeps a
        // local copy sealed under the same passphrase key (never
        // synced, never pushed) so a lost or reset keyring does not
        // strand the identity. Always vault-level: a member-scoped
        // parent would be a tracked meta path. Written before the
        // flip; an orphaned copy after a failed flip is inert.
        let local_path = self.path.join("meta/identity-local.enc");
        let local_sealed = crate::vault::identity::seal_identity(old_wrap_key, keys).ok()?;
        if super::write_vault_file(&local_path, &local_sealed).is_err() {
            return None;
        }
        let Ok(resealed) = crate::vault::identity::seal_identity(&fresh, keys) else {
            return None;
        };
        // write_vault_file is atomic (tmp+rename): a failure here
        // leaves the old passphrase-sealed file intact.
        if super::write_vault_file(identity_path, &resealed).is_err() {
            return None;
        }
        // The passphrase salt stays in the meta: the device-local
        // fallback copy is sealed under exactly this key.
        let mut updated = meta.clone();
        updated["mode"] = serde_json::Value::String("keystore".into());
        let meta_ok = serde_json::to_string_pretty(&updated)
            .ok()
            .and_then(|text| super::write_vault_file(meta_path, text.as_bytes()).ok())
            .is_some();
        if !meta_ok {
            // Restore the file so file and meta stay a consistent
            // passphrase pair; the keystore entry left behind is inert
            // (nothing references it while the meta says passphrase).
            if let Ok(back) = crate::vault::identity::seal_identity(old_wrap_key, keys) {
                let _ = super::write_vault_file(identity_path, &back);
            }
            return None;
        }
        Some(fresh)
    }

    /// The shared meta flip is only safe where no OTHER device
    /// depends on the passphrase-derived wrap key: the founder
    /// identity loads only on master-password devices, so migrating
    /// while this is the vault's single enrolled device affects this
    /// device alone. Multi-device vaults keep their creation mode —
    /// the per-device identity design is a tracked follow-up.
    fn identity_migration_allowed(&self) -> bool {
        self.device_manager.registry.devices.len() == 1
    }

    /// P1a routine identity rotation: generate a new keypair, re-seal under
    /// the same wrapping key, re-escrow under the recovery pubkey (read from
    /// `meta/identity-meta.json` — the phrase itself is not needed). The old
    fn unlock_tail_member(
        &mut self,
        member: &crate::vault::members::MemberUnlock,
        session_key: zeroize::Zeroizing<[u8; 32]>,
        sync_key: zeroize::Zeroizing<[u8; 32]>,
        devkey_seal: zeroize::Zeroizing<[u8; 32]>,
    ) -> Result<(), BaluardError> {
        let sealed_hex = member.identity_seed_sealed.as_deref().ok_or_else(|| {
            VaultError::InvalidOperation(
                "this device has no sealed identity seed; re-approve this member".into(),
            )
        })?;
        // Slice 0 (YubiKey plan): an hw-sealed device file must open under
        // the chip here too, or member unlock (and quick unlock, which
        // rides the same tail) would skip the tap the admin path pays.
        let privkey_path = self.path.join("meta/device-privkey.json");
        // C1 review fix: the hw open is not a check — its content key
        // re-keys the identity sealing. A seed under the bare KEK subkey
        // would leave shared folders readable without the chip.
        let identity_hw_key: Option<Zeroizing<[u8; 32]>> =
            if crate::vault::device_privkey::file_kind(&privkey_path)
                == crate::vault::device_privkey::PrivkeyFileKind::SealedHw
            {
                let (json, ck) = crate::vault::device_privkey::read_privkey_file_with_ck(
                    &privkey_path,
                    Some(&devkey_seal),
                )?;
                let ck = ck.expect("SealedHw open returns the content key");
                // Member devices sign commits with these keys too —
                // populate the process cache so post-unlock sync never
                // pays a second tap.
                if let Ok(keys) = parse_privkey_json(&json) {
                    cache_device_signing_key(&self.path, self.device_id, &keys);
                }
                Some(crate::crypto::hkdf_derive::derive_identity_hw_key(&ck)?)
            } else {
                None
            };
        let sealed = hex::decode(sealed_hex)
            .map_err(|_| VaultError::Corrupt("member identity seed".into()))?;
        // Prefer the hw-bound key; heal seeds still sealed under the bare
        // KEK subkey from before the fix by re-sealing in place.
        let keys = match &identity_hw_key {
            Some(ik) => {
                match crate::vault::identity::open_identity(ik, &sealed) {
                    Ok(keys) => keys,
                    Err(hw_err) => {
                        match crate::vault::identity::open_identity(&devkey_seal, &sealed) {
                            Ok(keys) => {
                                crate::vault::members::rebind_member_unlock_identity_seed(
                                    &self.path,
                                    &devkey_seal,
                                    ik,
                                )?;
                                keys
                            }
                            Err(_) => {
                                return Err(VaultError::InvalidOperation(format!(
                                    "this device's identity seed did not open; re-approve this member ({hw_err})"
                                ))
                                .into())
                            }
                        }
                    }
                }
            }
            None => crate::vault::identity::open_identity(&devkey_seal, &sealed).map_err(|e| {
                VaultError::InvalidOperation(format!(
                    "this device's identity seed did not open; re-approve this member ({e})"
                ))
            })?,
        };
        let member_id = crate::vault::members::member_id_for_device(&self.path, self.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation(
                    "this device is not bound to a member record; re-approve this member".into(),
                )
            })?;
        let smk = crate::vault::space_meta::open_space_wrap_with_hybrid(
            &self.path,
            &member_id,
            keys.wrapping_secret(),
            Some(&keys.hybrid_wrapping_secret_bytes()[..]),
        )
        .map_err(|e| match e {
            BaluardError::Crypto(CryptoError::HybridWrapRequiresUpdate) => e,
            other => BaluardError::from(VaultError::InvalidOperation(format!(
                "no readable space meta wrap for this member yet; sync and retry ({other})"
            ))),
        })?;
        let current_epoch = self.determine_current_epoch();
        // The devkey seal doubles as the identity sealing wrap key on the
        // member path (the seed is sealed under it), so identity rotation
        // works after PIN/KEK unlocks too. On an hw-sealed device the
        // hw-bound key takes over (C1 review fix).
        let identity_wrap_key = identity_hw_key
            .clone()
            .unwrap_or_else(|| devkey_seal.clone());

        self.state = VaultState::Unlocked(UnlockedState {
            root_key: None,
            space_group_key: None,
            smk: Some(smk),
            session_key,
            sync_key,
            devkey_seal,
            item_keys: HashMap::new(),
            current_epoch,
            identity: Some(keys),
            identity_wrap_key: Some(identity_wrap_key),
            identity_hw_key,
        });
        // C1: legacy plaintext re-seal + registry sync, same as the admin
        // tail. The admin-only metadata migration is skipped on member
        // devices (they cannot write meta/** tracked files).
        {
            let path = self.path.join("meta/device-privkey.json");
            let _ = crate::vault::device_privkey::reseal_if_legacy(
                &path,
                &self.unlocked().devkey_seal,
                Some(self.device_id),
            );
            let _ = crate::vault::device_privkey::write_device_id(&self.path, self.device_id);
        }
        self.sync_registry_to_device_manager();
        self.ensure_device_hybrid_keys_on_unlock();
        Ok(())
    }

    /// S3-7b: admin-side convergence after the flip. A crash between the
    /// marker write and the flip's re-encryption leaves files sealed under
    /// the Root-Key-derived meta keys; read each with those keys (by
    /// temporarily pointing the meta IKM back at the Root Key) and re-save
    /// through the standard savers (meta-IKM-keyed). Best-effort per file:
    /// every admin unlock re-converges until the vault is clean.
    fn converge_meta_after_flip(&mut self) {
        // Temporarily drop the SMK so the standard loaders read the
        // old-keyed files with the live Root Key derivation.
        let saved_smk = match &mut self.state {
            VaultState::Unlocked(u) => u.smk.take(),
            VaultState::Locked => None,
        };
        let folders = self.ciphers().list_folders().ok();
        let tags = self.ciphers().list_tags().ok();
        let profile = self.load_profile().ok();
        let settings = self.get_settings().ok();
        // Device names are settings-enc-sealed under the OUTGOING SMK:
        // capture before the swap, hand to the rewrite below.
        let device_names = self.stored_device_names().ok();
        let p2p_node_ids = self.stored_p2p_node_ids().ok();
        let p2p_enabled_by_device = self.stored_p2p_enabled_map().ok();
        let contacts = self.peers().load_contacts().ok();
        // The avatar read must happen INSIDE the dropped-SMK window:
        // post-marker crash bytes are root-domain, which neither the
        // SMK key nor the legacy SGK fallback can open once the SMK is
        // restored.
        let avatar_path = self.path.join("meta/avatar.enc");
        let avatar_bytes = avatar_path
            .exists()
            .then(|| std::fs::read(&avatar_path).ok())
            .flatten()
            .and_then(|blob| self.decrypt_avatar_blob(&blob).ok());
        if let VaultState::Unlocked(u) = &mut self.state {
            u.smk = saved_smk;
        }
        if let Some(f) = folders {
            let _ = self.ciphers().save_folders(&f);
        }
        if let Some(names) = tags {
            let index = crate::vault::manifest::TagIndex {
                tags: names,
                updated_at: crate::vault::templates::now_secs(),
            };
            let _ = self.ciphers().save_tags_enc(&index);
        }
        if let Some(p) = profile {
            let _ = self.save_profile(&p);
        }
        if let Some(s) = settings {
            let names = device_names.clone().filter(|m| !m.is_empty());
            let ids = p2p_node_ids.clone().filter(|m| !m.is_empty());
            let _ = self.write_settings_with_names(
                &s,
                names,
                ids,
                p2p_enabled_by_device.clone().filter(|m| !m.is_empty()),
            );
        }
        if let Some(c) = contacts {
            let _ = self.peers().save_contacts(&c);
        }
        // The avatar rides the same member-visible domain; migrate the
        // bytes snapshotted under the pre-flip key (best-effort, like
        // the five above).
        if let Some(bytes) = avatar_bytes
            && let Ok(key) = self.derive_avatar_key()
            && let Ok(new_blob) =
                crate::vault::avatar::encrypt_avatar(&zeroize::Zeroizing::new(key), &bytes)
        {
            let _ = super::write_vault_file(&avatar_path, &new_blob);
        }
        // A crash between the flip's marker write and its keywrap strip
        // leaves member Root Key wraps on disk; convergence removes them.
        self.spaces().strip_member_keywraps();
    }

    /// Re-seal the member-visible meta artifacts under a freshly rotated
    /// SMK and adopt that SMK in memory. The load pass runs while the
    /// OUTGOING SMK is still in `u.smk` (the files are old-keyed); the
    /// save pass runs after the swap, so everything re-seals under the
    /// new key. Returns false when any re-save failed — the caller keeps
    /// the pending marker so the next admin unlock retries the heal.
    pub(crate) fn reseal_meta_after_smk_rotate(
        &mut self,
        new_smk: zeroize::Zeroizing<[u8; 32]>,
    ) -> bool {
        let folders = self.ciphers().list_folders().ok();
        let tags = self.ciphers().list_tags().ok();
        let profile = self.load_profile().ok();
        let settings = self.get_settings().ok();
        // Device names are settings-enc-sealed under the OUTGOING SMK:
        // capture before the swap, hand to the rewrite below.
        let device_names = self.stored_device_names().ok();
        let p2p_node_ids = self.stored_p2p_node_ids().ok();
        let p2p_enabled_by_device = self.stored_p2p_enabled_map().ok();
        let contacts = self.peers().load_contacts().ok();
        let avatar_path = self.path.join("meta/avatar.enc");
        let avatar_bytes = avatar_path
            .exists()
            .then(|| std::fs::read(&avatar_path).ok())
            .flatten()
            .and_then(|blob| self.decrypt_avatar_blob(&blob).ok());
        if let VaultState::Unlocked(u) = &mut self.state {
            u.smk = Some(new_smk);
        }
        let mut ok = true;
        if let Some(f) = folders {
            ok &= self.ciphers().save_folders(&f).is_ok();
        }
        if let Some(names) = tags {
            let index = crate::vault::manifest::TagIndex {
                tags: names,
                updated_at: crate::vault::templates::now_secs(),
            };
            ok &= self.ciphers().save_tags_enc(&index).is_ok();
        }
        if let Some(p) = profile {
            ok &= self.save_profile(&p).is_ok();
        }
        if let Some(s) = settings {
            let names = device_names.clone().filter(|m| !m.is_empty());
            let ids = p2p_node_ids.clone().filter(|m| !m.is_empty());
            ok &= self
                .write_settings_with_names(
                    &s,
                    names,
                    ids,
                    p2p_enabled_by_device.clone().filter(|m| !m.is_empty()),
                )
                .is_ok();
        }
        if let Some(c) = contacts {
            ok &= self.peers().save_contacts(&c).is_ok();
        }
        if let Some(bytes) = avatar_bytes
            && let Ok(key) = self.derive_avatar_key()
            && let Ok(new_blob) =
                crate::vault::avatar::encrypt_avatar(&zeroize::Zeroizing::new(key), &bytes)
        {
            ok &= super::write_vault_file(&avatar_path, &new_blob).is_ok();
        }
        ok
    }

    /// Unlock-tail heal for a removal's interrupted SMK rotation: the
    /// pending marker carries the OUTGOING SMK, so the old-keyed meta
    /// files load under it and re-seal under the current one. Any load
    /// or save failure keeps the marker for the next attempt.
    fn heal_smk_pending_after_unlock(&mut self) {
        let old = match crate::vault::space_meta::read_smk_pending(&self.path) {
            None => return,
            Some(Err(())) => {
                crate::vault::space_meta::clear_smk_pending(&self.path);
                return;
            }
            Some(Ok(arr)) => arr,
        };
        let saved = match &mut self.state {
            VaultState::Unlocked(u) => u.smk.replace(old),
            VaultState::Locked => return,
        };
        let folders = self.ciphers().list_folders().ok();
        let tags = self.ciphers().list_tags().ok();
        let profile = self.load_profile().ok();
        let settings = self.get_settings().ok();
        // Device names are settings-enc-sealed under the OUTGOING SMK:
        // capture before the swap, hand to the rewrite below.
        let device_names = self.stored_device_names().ok();
        let p2p_node_ids = self.stored_p2p_node_ids().ok();
        let p2p_enabled_by_device = self.stored_p2p_enabled_map().ok();
        let contacts = self.peers().load_contacts().ok();
        let avatar_path = self.path.join("meta/avatar.enc");
        let avatar_bytes = avatar_path
            .exists()
            .then(|| std::fs::read(&avatar_path).ok())
            .flatten()
            .and_then(|blob| self.decrypt_avatar_blob(&blob).ok());
        if let VaultState::Unlocked(u) = &mut self.state {
            u.smk = saved;
        }
        let mut ok = folders.is_some()
            || tags.is_some()
            || profile.is_some()
            || settings.is_some()
            || contacts.is_some();
        if let Some(f) = folders {
            ok &= self.ciphers().save_folders(&f).is_ok();
        }
        if let Some(names) = tags {
            let index = crate::vault::manifest::TagIndex {
                tags: names,
                updated_at: crate::vault::templates::now_secs(),
            };
            ok &= self.ciphers().save_tags_enc(&index).is_ok();
        }
        if let Some(p) = profile {
            ok &= self.save_profile(&p).is_ok();
        }
        if let Some(s) = settings {
            let names = device_names.clone().filter(|m| !m.is_empty());
            let ids = p2p_node_ids.clone().filter(|m| !m.is_empty());
            ok &= self
                .write_settings_with_names(
                    &s,
                    names,
                    ids,
                    p2p_enabled_by_device.clone().filter(|m| !m.is_empty()),
                )
                .is_ok();
        }
        if let Some(c) = contacts {
            ok &= self.peers().save_contacts(&c).is_ok();
        }
        if let Some(bytes) = avatar_bytes
            && let Ok(key) = self.derive_avatar_key()
            && let Ok(new_blob) =
                crate::vault::avatar::encrypt_avatar(&zeroize::Zeroizing::new(key), &bytes)
        {
            ok &= super::write_vault_file(&avatar_path, &new_blob).is_ok();
        }
        if ok {
            crate::vault::space_meta::clear_smk_pending(&self.path);
        }
    }

    pub fn unlock_with_kek(&mut self, kek: &[u8; 32]) -> Result<(), BaluardError> {
        let result = self.unlock_tail(kek, None);
        if result.is_err() {
            clear_cached_device_signing_key(&self.path, self.device_id);
        }
        result
    }

    /// Legacy Contact view (docs/adr/0100-legacy-contact.md): unlock a
    /// cloned vault directly with the Root Key recovered from the kit's
    /// layer blob. The contact holds no password and no device keys —
    /// the passphrase already opened the kit — so nothing here touches
    /// keywraps or member unlocks. The canary proves the layer's Root
    /// Key is THIS vault's key before any derived key exists.
    pub fn open_with_root_key(
        path: &Path,
        root: &crate::keys::hierarchy::RootKey,
    ) -> Result<Self, BaluardError> {
        crate::vault::min_version::check_vault(path)?;
        let mut handle = VaultHandle::open(path)?;
        let canary_data =
            std::fs::read(path.join("meta/rk-canary.enc")).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => VaultError::Corrupt(
                    "this vault copy has no root canary; the kit cannot verify it".into(),
                ),
                _ => VaultError::Metadata(format!("reading root canary: {e}")),
            })?;
        crate::vault::canary::verify_rk_canary(root, &canary_data)?;

        let current_epoch = handle.determine_current_epoch();
        let flipped = crate::vault::space_meta::shape_flipped(&handle.path);
        let smk = if flipped {
            Some(crate::vault::space_meta::open_store(&handle.path, root)?)
        } else {
            None
        };
        let (session_key, sync_key, devkey_seal) =
            crate::crypto::hkdf_derive::derive_contact_view_keys(root.as_bytes())?;

        handle.state = VaultState::Unlocked(UnlockedState {
            root_key: Some(root.clone()),
            space_group_key: Some(crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(
                root,
                current_epoch,
            )),
            smk,
            session_key,
            sync_key,
            devkey_seal,
            item_keys: HashMap::new(),
            current_epoch,
            identity: None,
            identity_wrap_key: None,
            identity_hw_key: None,
        });
        Ok(handle)
    }

    /// S1a-2: member unlock tail — the KEK-canary check runs against the
    /// member's own canary (device-local member-unlock.json) instead of
    /// the founding device's vault-level canary.
    pub fn unlock_with_member_canary(
        &mut self,
        kek: &[u8; 32],
        member_canary: Vec<u8>,
    ) -> Result<(), BaluardError> {
        self.unlock_tail(kek, Some(member_canary))
    }

    fn unlock_tail(
        &mut self,
        kek: &[u8; 32],
        canary_override: Option<Vec<u8>>,
    ) -> Result<(), BaluardError> {
        crate::vault::min_version::check_vault(&self.path)?;
        // Step 2: Derive session + sync keys, plus the device-privkey seal
        // subkey (C1). The subkey, never the KEK, is retained post-unlock.
        let session_key = hkdf_derive::derive_session_key(kek)?;
        let sync_key = hkdf_derive::derive_sync_key(kek)?;
        let devkey_seal = hkdf_derive::derive_devkey_seal_key(kek)?;

        // Step 3: Verify KEK is correct by decrypting the KEK canary
        // Canary plaintext MUST equal b"baluard-kek-ok" — this catches wrong passwords
        // even when AES-GCM doesn't fail (cosmically unlikely but defense-in-depth).
        // Member devices (S1a-2) verify their own device-local canary.
        let canary_data = match canary_override {
            Some(canary) => canary,
            None => match crate::vault::members::load_member_unlock(&self.path, self.device_id)? {
                Some(member) => hex::decode(&member.kek_canary)
                    .map_err(|_| VaultError::Corrupt("member canary".into()))?,
                None => {
                    // Fail closed: the canary is the direct KEK proof. A
                    // missing file means incomplete or tampered metadata,
                    // and the old exists-guard let unlock proceed with an
                    // unverified password.
                    std::fs::read(self.path.join("meta/kek-canary.enc")).map_err(|e| {
                        match e.kind() {
                            std::io::ErrorKind::NotFound => VaultError::Corrupt(
                                "kek canary is missing; vault metadata is incomplete".into(),
                            ),
                            _ => VaultError::Metadata(format!("reading kek canary: {e}")),
                        }
                    })?
                }
            },
        };
        // No empty-skip: an empty canary can only be a corrupt member row or
        // a truncated override, and skipping here verified nothing
        super::canary::verify_kek_canary(&session_key, &canary_data)?;

        // M3: finish or roll back a hw rotation a previous session left
        // torn. AFTER the canary: a wrong-password guess must never pay a
        // chip touch (the heal opens the staged seal, which derives on
        // PerUse backends). No-op without staging; fail-safe when the
        // chip is gone (the staged seal cannot be inspected, so nothing
        // is decided).
        crate::vault::device_privkey::heal_pending_hw_rotation(
            &self.path,
            self.device_id,
            &devkey_seal,
        )?;

        // S3-7b: team-shape member devices hold no Root Key. Their unlock
        // path is identity seed (device-local, KEK-sealed) → identity keys
        // → the identity-keyed space.wrap → SMK → meta IKM. No keywrap
        // unwrap, no SGK, no Root Key ever enters memory.
        // F9: an ELEVATED member (Owner/Admin) whose keywrap has landed
        // takes the admin path below instead — their password is still
        // their own (the member canary verified above), but their powers
        // need the Root Key. The keywrap-existence conjunct keeps the
        // legacy no-binding fallback fail-closed: a device with no member
        // row has no keywrap file, so it can never ride the admin path.
        // Before the approval commit is pulled the keywrap is absent and
        // the member tail refuses with sync-and-retry, as for every
        // member.
        let flipped = crate::vault::space_meta::shape_flipped(&self.path);
        if flipped
            && let Some(member) =
                crate::vault::members::load_member_unlock(&self.path, self.device_id)?
        {
            let elevated_member = self.spaces().device_maps_to_admin(self.device_id)
                && self
                    .path
                    .join(format!("meta/keywrap/{}.json", self.device_id))
                    .exists();
            if !elevated_member {
                return self.unlock_tail_member(&member, session_key, sync_key, devkey_seal);
            }
        }
        // Founding/admin device — or an elevated member with their
        // keywrap on disk: the Root Key path below still runs; the SMK
        // comes from the sealed store so meta keys match the members'
        // HKDF(SMK) derivation.

        // Step 4 (cont.): admin/founding path — HPKE-decapsulate Root Key
        // using device private key (keyring or file).
        // If unwrap fails on a fast-path resolved device_id, fall back through other
        // enrolled candidates to provide self-healing recovery against corrupted or
        // spoofed meta/device-id entries (F1 self-healing fix).
        let mut hw_ck: Option<zeroize::Zeroizing<[u8; 32]>> = None;
        // The sealed privkey file is device-local and identical for every
        // keywrap candidate, so it is opened at most once per unlock; on
        // a PerUse backend every re-open is another tap. A failed open is
        // final for this unlock: adopt and the heal both need the same
        // keys, so neither retries it.
        let mut keys_cache: Option<(DevicePrivKeys, Option<zeroize::Zeroizing<[u8; 32]>>)> = None;
        let mut keys_failed = false;
        let (root_key, _matched_device_id) = {
            let attempt_unwrap = |dev_id: Uuid,
                                  keys_cache: &mut Option<(
                DevicePrivKeys,
                Option<zeroize::Zeroizing<[u8; 32]>>,
            )>,
                                  keys_failed: &mut bool,
                                  hw_ck: &mut Option<zeroize::Zeroizing<[u8; 32]>>|
             -> Result<RootKey, BaluardError> {
                let kw_path = self.path.join(format!("meta/keywrap/{dev_id}.json"));
                if !kw_path.exists() {
                    return Err(VaultError::NotFound(format!("keywrap for {dev_id}")).into());
                }
                let kw_json = std::fs::read_to_string(&kw_path)
                    .map_err(|e| VaultError::Metadata(format!("reading keywrap: {e}")))?;
                let parsed_kw = super::keywrap::parse_keywrap_json(&kw_json)?;
                if keys_cache.is_none() {
                    if *keys_failed {
                        // Short-circuit only; the caller surfaces the first,
                        // typed open error.
                        return Err(
                            VaultError::Metadata("device private key unavailable".into()).into(),
                        );
                    }
                    match load_device_privkeys_with_ck(
                        &self.path,
                        self.device_id,
                        Some(&devkey_seal),
                    ) {
                        Ok(pair) => *keys_cache = Some(pair),
                        Err(e) => {
                            *keys_failed = true;
                            return Err(e);
                        }
                    }
                }
                let (privs, ck) = keys_cache.as_ref().expect("keys opened above");
                // A keystore that opens but does not match any keywrap is a
                // stale/reinstalled device, not a wrong password: label it
                // so surfaces can offer re-pairing instead of retrying the
                // password field.
                let unwrapped = hpke_wrap::unwrap_for_recipient(
                    parsed_kw.suite,
                    &parsed_kw.ephemeral_public,
                    &parsed_kw.encrypted_key,
                    &parsed_kw.tag,
                    &privs.x25519,
                    privs.hybrid.as_deref().map(|s| &s[..]),
                    "root-key-keywrap",
                )
                .map_err(|e| match e {
                    CryptoError::HybridWrapRequiresUpdate | CryptoError::HybridDowngradeRefused => {
                        BaluardError::from(e)
                    }
                    _ => BaluardError::from(VaultError::DeviceUnpaired(format!(
                        "the connection key for device {dev_id} does not match this vault"
                    ))),
                })?;
                let rk_bytes: [u8; 64] = unwrapped
                    .as_slice()
                    .try_into()
                    .map_err(|_| VaultError::Corrupt("unwrapped root key not 64 bytes".into()))?;
                let rk = RootKey::from_bytes(rk_bytes);
                self.verify_root_key(&rk)?;
                *hw_ck = ck.clone();
                Ok(rk)
            };

            match attempt_unwrap(
                self.device_id,
                &mut keys_cache,
                &mut keys_failed,
                &mut hw_ck,
            ) {
                Ok(rk) => (rk, self.device_id),
                Err(primary_err) => {
                    if matches!(
                        primary_err,
                        BaluardError::Crypto(CryptoError::HybridWrapRequiresUpdate)
                    ) {
                        return Err(primary_err);
                    }
                    // The keys themselves could not be opened: adopt and
                    // the heal both need the same keys, so neither can do
                    // better — surface the typed open error directly.
                    if keys_failed {
                        return Err(primary_err);
                    }
                    if keys_cache.is_none() {
                        {
                            let pair = load_device_privkeys_with_ck(
                                &self.path,
                                self.device_id,
                                Some(&devkey_seal),
                            )?;
                            keys_cache = Some(pair)
                        }
                    }
                    // P3: prefer this device's fresh wrap from the committed
                    // rekey transaction (its own keywrap file is stale or
                    // missing after a rotation by another device) BEFORE the
                    // F1 cross-device heal: a survivor must not silently
                    // adopt another device's identity while its own wrap is
                    // recoverable.
                    if let Some(rk) =
                        self.adopt_rekey_txn_root(&mut hw_ck, keys_cache.as_ref().unwrap())?
                    {
                        (rk, self.device_id)
                    } else {
                        let keywrap_dir = self.path.join("meta/keywrap");
                        let mut healed = None;
                        if keywrap_dir.exists()
                            && let Ok(entries) = std::fs::read_dir(&keywrap_dir)
                        {
                            for entry in entries.flatten() {
                                if keys_failed {
                                    break;
                                }
                                let name = entry.file_name().to_string_lossy().to_string();
                                if let Some(id_str) = name.strip_suffix(".json")
                                    && let Ok(candidate_id) = Uuid::parse_str(id_str)
                                    && candidate_id != self.device_id
                                    && let Ok(rk) = attempt_unwrap(
                                        candidate_id,
                                        &mut keys_cache,
                                        &mut keys_failed,
                                        &mut hw_ck,
                                    )
                                {
                                    healed = Some((rk, candidate_id));
                                    break;
                                }
                            }
                        }

                        if let Some((rk, healed_id)) = healed {
                            self.device_id = healed_id;
                            let _ = crate::vault::device_privkey::write_device_id(
                                &self.path, healed_id,
                            );
                            // The session continues under the healed id:
                            // repopulate the signing cache under it so sync
                            // signs instead of falling back unsigned (the
                            // open above cached under the spoofed id).
                            if let Some((privs, _)) = keys_cache.as_ref() {
                                cache_device_signing_key(&self.path, healed_id, privs);
                            }
                            (rk, healed_id)
                        } else {
                            return Err(primary_err);
                        }
                    }
                }
            }
        };

        // Step 7: Determine current epoch from any existing cipher or RK canary
        let current_epoch = self.determine_current_epoch();

        // S3-7b: post-flip, the seven member-visible meta derivations take
        // HKDF(SMK); the admin opens the SMK from the sealed store. Pre-flip
        // the meta IKM derives from the live Root Key (identical behavior).
        let smk = if flipped {
            Some(crate::vault::space_meta::open_store(&self.path, &root_key)?)
        } else {
            None
        };
        let identity_hw_key = hw_ck.map(|ck| {
            crate::crypto::hkdf_derive::derive_identity_hw_key(&ck).expect("identity hw key HKDF")
        });

        self.state = VaultState::Unlocked(UnlockedState {
            root_key: Some(root_key.clone()),
            space_group_key: Some(crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(
                &root_key,
                current_epoch,
            )),
            smk,
            session_key,
            sync_key,
            devkey_seal,
            item_keys: HashMap::new(),
            current_epoch,
            identity: None,
            identity_wrap_key: None,
            identity_hw_key,
        });

        if flipped {
            // Convergence: a crash between the flip's marker write and its
            // file re-encryption leaves old-keyed files behind. Heal them
            // now (read with the Root Key derivation, re-save under the
            // new one), so the post-unlock session never sees a mix.
            // A removal's interrupted SMK rotation heals before the flip
            // convergence (the marker's outgoing key opens the stranded
            // meta; both then re-seal under the live key).
            self.heal_smk_pending_after_unlock();
            self.converge_meta_after_flip();
        }

        // Best-effort converge of an interrupted collection sweep: the
        // retry also runs before every rotation op, but unlocking is the
        // natural moment a transient cause (full disk, permissions) has
        // been fixed. Failure is logged, not fatal — rotation ops still
        // refuse loudly while the marker survives.
        if let Err(e) = self.spaces().converge_pending_sweeps(
            &crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(&root_key, current_epoch),
        ) {
            eprintln!("unlock: pending collection sweep did not converge: {e}");
        }

        // P1a: cache the identity when its sealing key is device-local (OS
        // keystore mode). Passphrase-fallback mode caches in unlock() where
        // the master password is still in scope.
        self.load_identity_cache(None);

        // C1: lazily re-seal a legacy plaintext device-privkey file now that
        // the KEK is proven correct. Best-effort — a failure must not fail
        // the unlock; the next unlock retries.
        {
            let path = self.path.join("meta/device-privkey.json");
            let _ = crate::vault::device_privkey::reseal_if_legacy(
                &path,
                &self.unlocked().devkey_seal,
                Some(self.device_id),
            );
            let _ = crate::vault::device_privkey::write_device_id(&self.path, self.device_id);
        }

        // M6 fix: ensure registries stay in sync after unlock
        self.sync_registry_to_device_manager();

        // Migrate plaintext metadata to encrypted format
        self.migrate_plaintext_metadata();

        // Wave PQ-1: lazily mint hybrid X-Wing device keypair on legacy vaults,
        // publish public key to devices.json / member record, and upgrade own
        // root keywrap. Best-effort so legacy read-only test fixtures still unlock.
        self.ensure_device_hybrid_keys_on_unlock();

        Ok(())
    }

    /// Replace the vault's recovery phrase with a fresh one. The current
    /// Root Key is re-wrapped under the new phrase, so the old phrase can
    /// no longer unwrap anything the moment this write lands. Gated on the
    /// current master password, never the old phrase: the owner holds the
    /// password, a phrase thief holds only the phrase, and rotation must
    fn migrate_plaintext_metadata(&self) {
        // S3-7b: the profile and activity legs write git-tracked meta/**
        // files that only admins may commit. On team-member devices
        // (no Root Key) the write would wedge the member's next push.
        let may_commit_meta = match &self.state {
            VaultState::Unlocked(u) => u.holds_root(),
            VaultState::Locked => false,
        };

        // Migrate folders.json -> folders.enc
        let folders_json = self.path.join("meta/folders.json");
        let folders_enc = self.path.join("meta/folders.enc");
        if folders_json.exists()
            && !folders_enc.exists()
            && let Ok(data) = std::fs::read_to_string(&folders_json)
            && let Ok(folders) = serde_json::from_str::<Vec<crate::vault::manifest::Folder>>(&data)
            && self.ciphers().save_folders(&folders).is_ok()
        {
            let _ = std::fs::remove_file(&folders_json);
        }

        // Migrate tag_index.json -> tags.enc
        let tags_json = self.path.join("meta/tag_index.json");
        let tags_enc = self.path.join("meta/tags.enc");
        if tags_json.exists()
            && !tags_enc.exists()
            && let Ok(data) = std::fs::read_to_string(&tags_json)
            && let Ok(index) = serde_json::from_str::<crate::vault::manifest::TagIndex>(&data)
            && self.ciphers().save_tags_enc(&index).is_ok()
        {
            let _ = std::fs::remove_file(&tags_json);
        }

        // Migrate settings.json identity fields -> profile.enc (admin
        // commit surface: meta/profile.enc + meta/settings-pub.json are
        // Admin rows — same wedge class as the activity leg).
        let profile_enc = self.path.join("meta/profile.enc");
        if may_commit_meta
            && !profile_enc.exists()
            && let Ok(settings) = self.get_settings()
        {
            let has_identity = settings.display_name.is_some()
                || settings.subtitle.is_some()
                || settings.avatar_ext.is_some();
            if has_identity {
                let profile = crate::vault::manifest::UserProfile {
                    display_name: settings.display_name,
                    subtitle: settings.subtitle,
                    avatar_ext: settings.avatar_ext,
                };
                let _ = self.save_profile_and_strip_settings(&profile);
            }
        }

        // Migrate device_activity.json -> activity.enc (admin commit
        // surface only — see the guard above).
        if may_commit_meta {
            let activity_enc = self.path.join("meta/activity.enc");
            if !activity_enc.exists() {
                let plaintext = crate::device_manager::DeviceActivityIndex::read(&self.path);
                if !plaintext.devices.is_empty() {
                    let _ = self.save_activity_enc(&plaintext);
                }
            }
        }
    }

    /// Envelope format version used for git-tracked writes on this vault:
    /// stays at v3 (`BALUARD_VERSION_LEGACY_V3`) while any enrolled device lacks a
    /// hybrid key and no v4 minimum client floor is stamped; returns v4 once all
    /// devices are hybrid-capable.
    pub fn write_envelope_version(&self) -> u8 {
        if self
            .path
            .join(super::min_version::MIN_CLIENT_VERSION_FILE)
            .exists()
        {
            return crate::BALUARD_VERSION;
        }
        if self.device_manager.registry.has_classic_only_device() {
            crate::BALUARD_VERSION_LEGACY_V3
        } else {
            crate::BALUARD_VERSION
        }
    }
    pub fn lock(&mut self) {
        self.state = VaultState::Locked;
        clear_cached_device_signing_key(&self.path, self.device_id);
        let path_clone = self.path.clone();
        let creation_ts = self
            .registry
            .devices
            .values()
            .map(|d| d.enrolled_at)
            .min()
            .unwrap_or(0);
        std::thread::spawn(move || {
            Self::normalize_timestamps_bg(&path_clone, creation_ts);
        });
    }

    /// Background timestamp normalization (static, no &self).
    fn normalize_timestamps_bg(vault_path: &std::path::Path, creation_ts: u64) {
        let target =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(creation_ts);

        fn set_mtime(path: &std::path::Path, target: std::time::SystemTime) {
            if let Ok(f) = std::fs::OpenOptions::new().write(true).open(path) {
                let _ = f.set_times(std::fs::FileTimes::new().set_modified(target));
            }
        }

        fn normalize_dir(dir: &std::path::Path, target: std::time::SystemTime) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        set_mtime(&path, target);
                    } else if path.is_dir() {
                        normalize_dir(&path, target);
                    }
                }
            }
        }

        // trash stays out: its mtime carries deletion time for purge_old_trash;
        // normalizing it made the next unlock-time purge wipe every trashed entry
        let dirs = ["ciphers", "meta"];
        for dir_name in &dirs {
            normalize_dir(&vault_path.join(dir_name), target);
        }
        if let Ok(entries) = std::fs::read_dir(vault_path) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|e| e == "enc") {
                    set_mtime(&path, target);
                }
            }
        }
    }

    /// Check if vault is unlocked.
    pub fn is_unlocked(&self) -> bool {
        matches!(self.state, VaultState::Unlocked(_))
    }

    /// Whether the unlocked session holds the Root Key (admin surface).
    /// Locked handles report false.
    pub fn holds_root(&self) -> bool {
        matches!(&self.state, VaultState::Unlocked(u) if u.holds_root())
    }

    /// Device-privkey seal subkey (C1). `Some` only while unlocked: the
    /// subkey lives in `UnlockedState` and is dropped on lock, exactly like
    /// the session key. Consumers: daemon sync signing (autosync), direct
    /// CLI sync after an in-process unlock.
    pub fn devkey_seal(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        match &self.state {
            VaultState::Unlocked(u) => Some(u.devkey_seal.clone()),
            VaultState::Locked => None,
        }
    }

    /// Helper: get vault path as &Path for observer hooks.
    pub(crate) fn vault_path_as_ref(&self) -> Option<&Path> {
        Some(&self.path)
    }

    /// M6 fix: sync VaultHandle.registry with device_manager.registry.
    /// Call after loading or mutating either registry.
    pub(crate) fn sync_registry_to_device_manager(&mut self) {
        self.device_manager.registry = self.registry.clone();
    }

    /// Sync VaultHandle.registry with device_manager.registry.
    /// Call after operations that mutate device_manager's registry.
    pub(crate) fn sync_registry_from_device_manager(&mut self) {
        self.registry = self.device_manager.registry.clone();
    }

    /// Get a reference to the unlocked state (panics if locked).
    pub fn unlocked(&self) -> &UnlockedState {
        match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => panic!("vault is locked"),
        }
    }

    /// Get a mutable reference to the unlocked state (panics if locked).
    pub fn unlocked_mut(&mut self) -> &mut UnlockedState {
        match &mut self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => panic!("vault is locked"),
        }
    }

    /// Derive the avatar encryption key from the member-visible meta
    /// domain (raw root bytes pre-flip, HKDF-expanded SMK post-flip).
    /// Domain-separated from the legacy epoch-bound SGK derivation; on
    /// member devices this works wherever the profile does.
    pub fn derive_avatar_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        crate::crypto::hkdf_derive::derive_avatar_key(&self.unlocked().meta_ikm())
            .map_err(BaluardError::from)
    }

    /// Decrypt an avatar blob, trying the meta-domain key first and
    /// falling back to the legacy epoch-bound SGK derivation for blobs
    /// written before the re-home. Convergent: any rewrite migrates the
    /// blob; a rotation migrates the rest.
    pub fn decrypt_avatar_blob(&self, blob: &[u8]) -> Result<Vec<u8>, BaluardError> {
        match crate::vault::avatar::decrypt_avatar(&*self.derive_avatar_key()?, blob) {
            Ok(bytes) => Ok(bytes),
            Err(_) => match self.unlocked().sgk() {
                Ok(sgk) => {
                    crate::vault::avatar::decrypt_avatar(&sgk.derive_avatar_key(sgk.epoch()), blob)
                        .map_err(BaluardError::from)
                }
                Err(_) => Err(VaultError::Metadata("avatar could not be decrypted".into()).into()),
            },
        }
    }

    /// Encrypt metadata JSON and write to disk atomically.
    /// Shared by save_folders, save_tags_enc, save_profile.
    /// Caller must ensure vault is unlocked and derive the key.
    pub(crate) fn encrypt_and_write_meta(
        &self,
        key: &[u8; 32],
        json: &[u8],
        enc_path: &std::path::Path,
        epoch: u64,
    ) -> Result<(), BaluardError> {
        let env_version = self.write_envelope_version();
        let nonce = crate::crypto::aead::build_random_nonce();
        let aad = crate::crypto::aead::build_aad_for_version(
            env_version,
            self.vault_id,
            crate::types::ObjectType::Meta,
            Uuid::nil(),
            None,
            crate::ALG_AES_256_GCM,
            epoch,
            1,
        );
        let header = crate::types::EnvelopeHeader {
            version: env_version,
            alg_id: crate::ALG_AES_256_GCM,
            key_epoch: epoch,
            update_seq: 1,
            tier: None,
        };
        let envelope = crate::crypto::aead::encrypt(key, json, &aad, &nonce, header)?;
        let envelope_bytes = crate::vault::envelope::serialize(&envelope)?;
        super::write_vault_file(enc_path, &envelope_bytes)?;
        Ok(())
    }

    /// Get vault settings (reads from disk).
    pub fn get_settings(&self) -> Result<crate::vault::manifest::VaultSettings, BaluardError> {
        // Split storage (2026-06-26): display prefs in plaintext settings-pub.json,
        // the rest encrypted under the root key in settings.enc. Legacy
        // settings.json is migrated on first unlock.
        //
        // Public (pre-unlock) fields: theme + lang.
        // Encrypted (post-unlock) fields: vault_timeout, default_uri_match,
        // fetch_favicons, slug, enrollment_policy. slug confirmed to have no
        // pre-unlock consumer (authoritative source is the .baluard marker +
        // registry); the rest are post-unlock only.
        let pub_path = self.path.join("meta/settings-pub.json");
        let enc_path = self.path.join("meta/settings.enc");
        let legacy_path = self.path.join("meta/settings.json");

        // 1. Plaintext public prefs (theme + lang). Fall back to legacy
        //    meta/locale for lang during migration.
        let (theme, lang) = if pub_path.exists() {
            let data = std::fs::read_to_string(&pub_path)?;
            let v: serde_json::Value = serde_json::from_str(&data)
                .map_err(|e| VaultError::Metadata(format!("settings-pub parse: {e}")))?;
            (
                v.get("theme")
                    .and_then(|t| serde_json::from_value(t.clone()).ok()),
                v.get("lang").and_then(|l| l.as_str()).map(String::from),
            )
        } else {
            // Legacy: no settings-pub.json yet. lang lived in meta/locale or
            // settings.json; theme only in settings.json. The migration below
            // (or the legacy fallback path) fills these in.
            let lang = self.load_locale().or_else(|| {
                std::fs::read_to_string(&legacy_path).ok().and_then(|d| {
                    serde_json::from_str::<serde_json::Value>(&d)
                        .ok()
                        .and_then(|v| v["lang"].as_str().map(String::from))
                })
            });
            let theme = std::fs::read_to_string(&legacy_path).ok().and_then(|d| {
                serde_json::from_str::<serde_json::Value>(&d)
                    .ok()
                    .and_then(|v| serde_json::from_value(v["theme"].clone()).ok())
            });
            (theme, lang)
        };

        // 2. Encrypted settings. Requires unlocked vault.
        let encrypted = match &self.state {
            VaultState::Unlocked(unlocked) => {
                if enc_path.exists() {
                    let key =
                        hkdf_derive::derive_settings_key(&unlocked.meta_ikm()).map_err(|e| {
                            VaultError::Metadata(format!("settings key derivation: {e}"))
                        })?;
                    let data = std::fs::read(&enc_path)?;
                    let envelope = crate::vault::envelope::deserialize(&data)?;
                    let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
                    Some(
                        serde_json::from_slice::<crate::vault::manifest::EncryptedSettings>(
                            &decrypted,
                        )
                        .map_err(|e| VaultError::Metadata(format!("settings.enc parse: {e}")))?,
                    )
                } else {
                    None
                }
            }
            VaultState::Locked => None,
        };

        // 3. Legacy migration: if settings.enc is absent but settings.json
        //    exists, read the encrypted fields from it. The next save_settings
        //    (or an explicit migrate) writes settings.enc and settings-pub.json,
        //    deprecating settings.json.
        let (enc_fields, migrated_lang) = match encrypted {
            Some(e) => (Some(e), None),
            None => {
                // Locked vaults with a live settings.enc must NOT fall
                // through to the tamperable legacy plaintext: its
                // policy fields are unauthenticated. The legacy file is
                // only read when it is still the only source.
                if legacy_path.exists() && !enc_path.exists() {
                    let data = std::fs::read_to_string(&legacy_path)?;
                    let v: serde_json::Value = serde_json::from_str(&data)
                        .map_err(|e| VaultError::Metadata(format!("settings parse: {e}")))?;
                    let enc = crate::vault::manifest::EncryptedSettings {
                        vault_timeout: serde_json::from_value(v["vault_timeout"].clone())
                            .unwrap_or_else(|_| {
                                crate::vault::manifest::VaultTimeout::default_for_new()
                            }),
                        default_uri_match: serde_json::from_value(v["default_uri_match"].clone())
                            .ok(),
                        fetch_favicons: v["fetch_favicons"].as_bool(),
                        slug: v["slug"].as_str().map(String::from),
                        device_names: None,
                        p2p_node_ids: None,
                        p2p_enabled_by_device: v
                            .get("p2p_enabled_by_device")
                            .and_then(|x| x.as_object())
                            .map(|o| {
                                o.iter()
                                    .filter_map(|(k, v)| Some((k.clone(), v.as_bool()?)))
                                    .collect()
                            }),
                        enrollment_policy: serde_json::from_value(v["enrollment_policy"].clone())
                            .unwrap_or(crate::vault::manifest::EnrollmentPolicy::Strict),
                        // Space policy post-dates the legacy split: legacy
                        // files never carry it, so defaults apply.
                        space_invite_authority: Default::default(),
                        allow_viewer_export: false,
                        guest_enabled: None,
                        trash_policy: Default::default(),
                        restore_policy: Default::default(),
                        join_approval: Default::default(),
                        quorum_admin_ops: None,
                        collection_create_authority: Default::default(),
                        // These post-date the legacy settings.json split: a
                        // legacy file never carries them.
                        custom_equivalent_domains: None,
                        family_shared_collection: None,
                        default_add_collection: None,
                        personal_merge: None,
                        suggest_app_logins: None,
                        trusted_app_packages: None,
                        rejected_app_packages: None,
                    };
                    let legacy_lang = v["lang"].as_str().map(String::from);
                    (Some(enc), legacy_lang)
                } else {
                    (None, None)
                }
            }
        };

        // 4. Assemble. Effective lang prefers the explicit pub value, then the
        //    legacy-file value discovered during migration.
        let lang = lang.or(migrated_lang);
        Ok(crate::vault::manifest::VaultSettings {
            vault_timeout: enc_fields
                .as_ref()
                .map(|e| e.vault_timeout)
                .unwrap_or_else(crate::vault::manifest::VaultTimeout::default_for_new),
            theme,
            lang,
            default_uri_match: enc_fields.as_ref().and_then(|e| e.default_uri_match),
            fetch_favicons: enc_fields.as_ref().and_then(|e| e.fetch_favicons),
            slug: enc_fields.as_ref().and_then(|e| e.slug.clone()),
            // Identity fields live in profile.enc now; kept for struct compat.
            display_name: None,
            subtitle: None,
            avatar_ext: None,
            custom_equivalent_domains: enc_fields
                .as_ref()
                .and_then(|e| e.custom_equivalent_domains.clone()),
            family_shared_collection: enc_fields.as_ref().and_then(|e| e.family_shared_collection),
            default_add_collection: enc_fields.as_ref().and_then(|e| e.default_add_collection),
            personal_merge: enc_fields.as_ref().and_then(|e| e.personal_merge),
            suggest_app_logins: enc_fields.as_ref().and_then(|e| e.suggest_app_logins),
            trusted_app_packages: enc_fields
                .as_ref()
                .and_then(|e| e.trusted_app_packages.clone()),
            rejected_app_packages: enc_fields
                .as_ref()
                .and_then(|e| e.rejected_app_packages.clone()),
            enrollment_policy: enc_fields.as_ref().map(|e| e.enrollment_policy).unwrap_or(
                // No encrypted settings and no legacy file (step 3 already
                // handled the legacy case above, Strict for field-less old
                // files): a fresh vault pre-first-save. New vaults are
                // Personal (product intent); the old unconditional Strict
                // fallback poisoned creation — save_settings persisted
                // Strict, clones inherited it, and every phrase enrollment
                // then correctly rejected (multi-device e2e spike,
                // 2026-10-03). Creation now always saves settings, so this
                // branch only serves pre-save reads.
                crate::vault::manifest::EnrollmentPolicy::Personal,
            ),
            space_invite_authority: enc_fields
                .as_ref()
                .map(|e| e.space_invite_authority)
                .unwrap_or_default(),
            allow_viewer_export: enc_fields
                .as_ref()
                .map(|e| e.allow_viewer_export)
                .unwrap_or(false),
            guest_enabled: enc_fields.as_ref().and_then(|e| e.guest_enabled),
            trash_policy: enc_fields
                .as_ref()
                .map(|e| e.trash_policy)
                .unwrap_or_default(),
            restore_policy: enc_fields
                .as_ref()
                .map(|e| e.restore_policy)
                .unwrap_or_default(),
            join_approval: enc_fields
                .as_ref()
                .map(|e| e.join_approval)
                .unwrap_or_default(),
            quorum_admin_ops: enc_fields.as_ref().and_then(|e| e.quorum_admin_ops),
            collection_create_authority: enc_fields
                .as_ref()
                .map(|e| e.collection_create_authority)
                .unwrap_or_default(),
        })
    }

    /// Save vault settings using the split layout: theme+lang to plaintext
    /// settings-pub.json, everything else to encrypted settings.enc. Performs
    /// a one-time migration from legacy settings.json if it still exists.
    pub fn save_settings(
        &self,
        settings: &crate::vault::manifest::VaultSettings,
    ) -> Result<(), BaluardError> {
        // Normal callers: read the stored maps with the live key. The
        // rotation paths must use write_settings_with_names instead —
        // after the root swap this read would try the OLD file under
        // the NEW key and fail.
        let names = self.stored_device_names()?;
        let node_ids = self.stored_p2p_node_ids()?;
        let p2p_enabled_by_device = self.stored_p2p_enabled_map()?;
        self.write_settings_with_names(
            settings,
            if names.is_empty() { None } else { Some(names) },
            if node_ids.is_empty() {
                None
            } else {
                Some(node_ids)
            },
            (!p2p_enabled_by_device.is_empty()).then_some(p2p_enabled_by_device),
        )
    }

    /// Settings rewrite with caller-captured sealed maps: the rotation
    /// flows read the maps BEFORE the root swap and hand them back here
    /// afterwards (losing them would un-publish device names and P2P
    /// NodeIds on every key rotation).
    pub(crate) fn write_settings_with_names(
        &self,
        settings: &crate::vault::manifest::VaultSettings,
        device_names: Option<std::collections::HashMap<String, String>>,
        p2p_node_ids: Option<std::collections::HashMap<String, String>>,
        p2p_enabled_by_device: Option<std::collections::HashMap<String, bool>>,
    ) -> Result<(), BaluardError> {
        let pub_path = self.path.join("meta/settings-pub.json");
        let enc_path = self.path.join("meta/settings.enc");

        // Public prefs (plaintext, pre-unlock). Merge with the existing
        // file so keys owned by other writers (the S2 space shape flag)
        // survive a settings save.
        let mut pub_json: serde_json::Value = std::fs::read_to_string(&pub_path)
            .ok()
            .and_then(|data| serde_json::from_str(&data).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        pub_json["theme"] = serde_json::json!(settings.theme);
        pub_json["lang"] = serde_json::json!(settings.lang);
        let pub_str = serde_json::to_string_pretty(&pub_json)
            .map_err(|e| VaultError::Metadata(format!("settings-pub serialization: {e}")))?;
        super::write_vault_file(&pub_path, pub_str.as_bytes())?;

        // Encrypted settings (post-unlock only).
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => {
                // Locked save: only the public prefs can be persisted. This is
                // rare (settings.set is token-gated), but be safe.
                return Ok(());
            }
        };
        let enc_settings = crate::vault::manifest::EncryptedSettings {
            vault_timeout: settings.vault_timeout,
            default_uri_match: settings.default_uri_match,
            fetch_favicons: settings.fetch_favicons,
            slug: settings.slug.clone(),
            // C5: carry the caller-provided map across rewrites —
            // VaultSettings does not carry it.
            device_names,
            p2p_node_ids,
            p2p_enabled_by_device,
            enrollment_policy: settings.enrollment_policy,
            space_invite_authority: settings.space_invite_authority,
            allow_viewer_export: settings.allow_viewer_export,
            guest_enabled: settings.guest_enabled,
            trash_policy: settings.trash_policy,
            restore_policy: settings.restore_policy,
            join_approval: settings.join_approval,
            quorum_admin_ops: settings.quorum_admin_ops,
            collection_create_authority: settings.collection_create_authority,
            custom_equivalent_domains: settings.custom_equivalent_domains.clone(),
            family_shared_collection: settings.family_shared_collection,
            default_add_collection: settings.default_add_collection,
            personal_merge: settings.personal_merge,
            suggest_app_logins: settings.suggest_app_logins,
            trusted_app_packages: settings.trusted_app_packages.clone(),
            rejected_app_packages: settings.rejected_app_packages.clone(),
        };
        let key = hkdf_derive::derive_settings_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("settings key derivation: {e}")))?;
        // Every write re-encrypts with a fresh nonce, so an identical
        // rewrite still dirties the git-tracked file on a device that never
        // commits. Skip when the on-disk plaintext equals the new one; a
        // decrypt or parse failure (root-key rotation, corrupt file) falls
        // through to write. A skipped save keeps the old envelope epoch;
        // reads decrypt with the stored AAD, so that is cosmetic.
        let unchanged = std::fs::read(&enc_path)
            .ok()
            .and_then(|data| crate::vault::envelope::deserialize(&data).ok())
            .and_then(|envelope| crate::crypto::aead::decrypt(&key, &envelope).ok())
            .and_then(|plain| {
                serde_json::from_slice::<crate::vault::manifest::EncryptedSettings>(&plain).ok()
            })
            .is_some_and(|existing| existing == enc_settings);
        if !unchanged {
            let json = serde_json::to_vec(&enc_settings)
                .map_err(|e| VaultError::Metadata(format!("settings.enc serialization: {e}")))?;
            self.encrypt_and_write_meta(&key, &json, &enc_path, unlocked.current_epoch)?;
        }

        // One-time migration: drop the legacy plaintext settings.json now that
        // the split files are written. Identity fields already live in
        // profile.enc; nothing else remains here.
        let legacy = self.path.join("meta/settings.json");
        if legacy.exists() {
            let _ = std::fs::remove_file(&legacy);
        }
        Ok(())
    }

    /// Device display names from the encrypted settings map (audit C5).
    /// Empty map when the vault is locked or the file is absent. The
    /// registry file may briefly hold names pre-migration; this accessor is
    /// the post-unlock source of truth.
    pub fn device_display_names(&self) -> std::collections::HashMap<String, String> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return std::collections::HashMap::new(),
        };
        let enc_path = self.path.join("meta/settings.enc");
        if !enc_path.exists() {
            return std::collections::HashMap::new();
        }
        let Ok(key) = hkdf_derive::derive_settings_key(&unlocked.meta_ikm()) else {
            return std::collections::HashMap::new();
        };
        let Ok(data) = std::fs::read(&enc_path) else {
            return std::collections::HashMap::new();
        };
        let Ok(envelope) = crate::vault::envelope::deserialize(&data) else {
            return std::collections::HashMap::new();
        };
        let Ok(decrypted) = crate::crypto::aead::decrypt(&key, &envelope) else {
            return std::collections::HashMap::new();
        };
        serde_json::from_slice::<crate::vault::manifest::EncryptedSettings>(&decrypted)
            .ok()
            .and_then(|e| e.device_names)
            .unwrap_or_default()
    }

    /// Error-propagating read of the stored device-name map, for
    /// rewrite paths: a transient settings.enc failure must not be
    /// mistaken for "no names stored" and erase the map on save.
    pub(crate) fn stored_device_names(
        &self,
    ) -> Result<std::collections::HashMap<String, String>, BaluardError> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Ok(std::collections::HashMap::new()),
        };
        let enc_path = self.path.join("meta/settings.enc");
        if !enc_path.exists() {
            return Ok(std::collections::HashMap::new());
        }
        let key = hkdf_derive::derive_settings_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("settings key derivation: {e}")))?;
        let data = std::fs::read(&enc_path)?;
        let envelope = crate::vault::envelope::deserialize(&data)?;
        let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
        let enc: crate::vault::manifest::EncryptedSettings = serde_json::from_slice(&decrypted)
            .map_err(|e| VaultError::Metadata(format!("settings.enc parse: {e}")))?;
        Ok(enc.device_names.unwrap_or_default())
    }

    /// Error-propagating read of the stored P2P NodeId map. A transient
    /// settings.enc failure must not erase the map on rewrite (same rule
    /// as stored_device_names).
    pub fn stored_p2p_node_ids(
        &self,
    ) -> Result<std::collections::HashMap<String, String>, BaluardError> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Ok(std::collections::HashMap::new()),
        };
        let enc_path = self.path.join("meta/settings.enc");
        if !enc_path.exists() {
            return Ok(std::collections::HashMap::new());
        }
        let key = hkdf_derive::derive_settings_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("settings key derivation: {e}")))?;
        let data = std::fs::read(&enc_path)?;
        let envelope = crate::vault::envelope::deserialize(&data)?;
        let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
        let enc: crate::vault::manifest::EncryptedSettings = serde_json::from_slice(&decrypted)
            .map_err(|e| VaultError::Metadata(format!("settings.enc parse: {e}")))?;
        Ok(enc.p2p_node_ids.unwrap_or_default())
    }

    /// The per-device P2P armed map (ADR 0123). Empty when the vault is
    /// locked or the file is absent.
    pub fn stored_p2p_enabled_map(
        &self,
    ) -> Result<std::collections::HashMap<String, bool>, BaluardError> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Ok(std::collections::HashMap::new()),
        };
        let enc_path = self.path.join("meta/settings.enc");
        if !enc_path.exists() {
            return Ok(std::collections::HashMap::new());
        }
        let key = hkdf_derive::derive_settings_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("settings key derivation: {e}")))?;
        let data = std::fs::read(&enc_path)?;
        let envelope = crate::vault::envelope::deserialize(&data)?;
        let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
        let enc: crate::vault::manifest::EncryptedSettings = serde_json::from_slice(&decrypted)
            .map_err(|e| VaultError::Metadata(format!("settings.enc parse: {e}")))?;
        Ok(enc.p2p_enabled_by_device.unwrap_or_default())
    }

    /// Whether this device wants P2P sync armed (ADR 0123 startup dial).
    /// False when the vault is locked, the file is absent, or the device
    /// has no entry.
    pub fn stored_p2p_enabled(&self, device_id: &str) -> Result<bool, BaluardError> {
        Ok(self
            .stored_p2p_enabled_map()?
            .get(device_id)
            .copied()
            .unwrap_or(false))
    }

    /// Arm or disarm THIS device's persisted P2P flag. No-op when
    /// unchanged so toggling never dirties git.
    pub fn set_p2p_enabled(&self, device_id: &str, on: bool) -> Result<(), BaluardError> {
        let mut map = self.stored_p2p_enabled_map()?;
        if map.get(device_id).copied().unwrap_or(false) == on {
            return Ok(());
        }
        map.insert(device_id.to_string(), on);
        let settings = self.get_settings()?;
        let ids = self.stored_p2p_node_ids()?;
        let names = self.stored_device_names()?;
        self.write_settings_with_names(
            &settings,
            if names.is_empty() { None } else { Some(names) },
            if ids.is_empty() { None } else { Some(ids) },
            (!map.is_empty()).then_some(map),
        )
    }

    /// Publish this device's P2P NodeId into the encrypted settings map
    /// (p2p-nodeid-discovery proposal: each device writes only its own
    /// entry). No-op when the entry is unchanged, so repeated enables do
    /// not dirty the git-tracked file.
    pub fn store_p2p_node_id(&self, device_id: &str, node_id: &str) -> Result<(), BaluardError> {
        let mut ids = self.stored_p2p_node_ids()?;
        if ids.get(device_id).map(String::as_str) == Some(node_id) {
            return Ok(());
        }
        ids.insert(device_id.to_string(), node_id.to_string());
        let settings = self.get_settings()?;
        self.write_settings_with_names(
            &settings,
            Some(self.stored_device_names()?).filter(|m| !m.is_empty()),
            Some(ids),
            (!self.stored_p2p_enabled_map()?.is_empty()).then_some(self.stored_p2p_enabled_map()?),
        )
    }

    /// Drop a device's published P2P NodeId (revocation): the revoked
    /// device's NodeId must leave the roster with the roster delta, and
    /// peers close its streams on the next roster refresh. Other
    /// devices' entries are kept.
    pub fn remove_p2p_node_id(&self, device_id: &str) -> Result<(), BaluardError> {
        let mut ids = self.stored_p2p_node_ids()?;
        if ids.remove(device_id).is_none() {
            return Ok(());
        }
        let settings = self.get_settings()?;
        self.write_settings_with_names(
            &settings,
            Some(self.stored_device_names()?).filter(|m| !m.is_empty()),
            (!ids.is_empty()).then_some(ids),
            (!self.stored_p2p_enabled_map()?.is_empty()).then_some(self.stored_p2p_enabled_map()?),
        )
    }

    /// Fold plaintext device display names from meta/devices.json into the
    /// encrypted settings map and strip them from the registry file
    /// (audit C5: devices.json is git-tracked; names are PII). Idempotent —
    /// re-runs re-fold names reintroduced by a legacy remote's registry
    /// during sync and then no-op. Best-effort callers may log and continue.
    pub fn migrate_device_names_into_settings(&self) -> Result<(), BaluardError> {
        // Requires the root key (settings.enc encryption). Pre-unlock is a
        // no-op; the next unlock retries.
        if !self.is_unlocked() {
            return Ok(());
        }
        let reg_path = self.path.join("meta/devices.json");
        let Some(reg_json) = std::fs::read_to_string(&reg_path).ok() else {
            return Ok(());
        };
        let Ok(mut reg) = serde_json::from_str::<crate::devices::DeviceRegistry>(&reg_json) else {
            // Corrupt registry: leave untouched; sync surfaces it elsewhere.
            return Ok(());
        };

        // Fold every non-empty name into the encrypted map and blank it.
        let mut names = self.stored_device_names()?;
        let node_ids = self.stored_p2p_node_ids()?;
        let mut folded = false;
        for (id, entry) in reg.devices.iter_mut() {
            if !entry.name.is_empty() {
                names.insert(id.to_string(), std::mem::take(&mut entry.name));
                folded = true;
            }
        }
        if !folded {
            return Ok(()); // already clean: the common path after first run
        }

        // Persist the map first, then the stripped registry. A crash between
        // the two only causes a redundant re-fold on the next unlock.
        let settings = self.get_settings()?;
        let enc = crate::vault::manifest::EncryptedSettings {
            vault_timeout: settings.vault_timeout,
            default_uri_match: settings.default_uri_match,
            fetch_favicons: settings.fetch_favicons,
            slug: settings.slug.clone(),
            p2p_enabled_by_device: (!self.stored_p2p_enabled_map().unwrap_or_default().is_empty())
                .then_some(self.stored_p2p_enabled_map().unwrap_or_default()),
            device_names: Some(names),
            p2p_node_ids: (!node_ids.is_empty()).then_some(node_ids),
            family_shared_collection: settings.family_shared_collection,
            default_add_collection: settings.default_add_collection,
            personal_merge: settings.personal_merge,
            enrollment_policy: settings.enrollment_policy,
            // The fold rewrite must carry every encrypted field or the
            // migration would silently wipe them (settings.enc is the
            // only store for these).
            space_invite_authority: settings.space_invite_authority,
            allow_viewer_export: settings.allow_viewer_export,
            guest_enabled: settings.guest_enabled,
            trash_policy: settings.trash_policy,
            restore_policy: settings.restore_policy,
            join_approval: settings.join_approval,
            quorum_admin_ops: settings.quorum_admin_ops,
            collection_create_authority: settings.collection_create_authority,
            custom_equivalent_domains: settings.custom_equivalent_domains.clone(),
            suggest_app_logins: settings.suggest_app_logins,
            trusted_app_packages: settings.trusted_app_packages.clone(),
            rejected_app_packages: settings.rejected_app_packages.clone(),
        };
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Ok(()),
        };
        let key = hkdf_derive::derive_settings_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("settings key derivation: {e}")))?;
        let json = serde_json::to_vec(&enc)
            .map_err(|e| VaultError::Metadata(format!("settings.enc serialization: {e}")))?;
        let enc_path = self.path.join("meta/settings.enc");
        self.encrypt_and_write_meta(&key, &json, &enc_path, unlocked.current_epoch)?;

        let stripped = reg
            .to_deterministic_json()
            .map_err(|e| VaultError::Metadata(format!("devices serialization: {e}")))?;
        super::write_vault_file(&reg_path, stripped.as_bytes())?;
        Ok(())
    }

    /// Load encrypted user profile from meta/profile.enc.
    /// Returns default (empty) profile if file doesn't exist yet.
    /// Falls back to reading identity fields from plaintext settings.json (legacy).
    pub fn load_profile(&self) -> Result<crate::vault::manifest::UserProfile, BaluardError> {
        let enc_path = self.path.join("meta/profile.enc");
        if enc_path.exists() {
            let unlocked = match &self.state {
                VaultState::Unlocked(u) => u,
                VaultState::Locked => return Err(VaultError::Locked.into()),
            };
            let key = hkdf_derive::derive_profile_key(&unlocked.meta_ikm())
                .map_err(|e| VaultError::Metadata(format!("profile key derivation: {e}")))?;
            let data = std::fs::read(&enc_path)?;
            let envelope = crate::vault::envelope::deserialize(&data)?;
            let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
            let profile: crate::vault::manifest::UserProfile =
                serde_json::from_slice(&decrypted)
                    .map_err(|e| VaultError::Metadata(format!("profile decrypt parse: {e}")))?;
            // Cleanup: strip stale identity fields from plaintext settings.json
            // (crash window: profile.enc written but settings.json not yet stripped)
            if let Ok(mut settings) = self.get_settings()
                && (settings.display_name.is_some()
                    || settings.subtitle.is_some()
                    || settings.avatar_ext.is_some())
            {
                settings.display_name = None;
                settings.subtitle = None;
                settings.avatar_ext = None;
                let _ = self.save_settings(&settings);
            }
            return Ok(profile);
        }

        // Legacy fallback: extract identity fields from plaintext settings.json
        if let Ok(settings) = self.get_settings() {
            return Ok(crate::vault::manifest::UserProfile {
                display_name: settings.display_name,
                subtitle: settings.subtitle,
                avatar_ext: settings.avatar_ext,
            });
        }

        Ok(crate::vault::manifest::UserProfile {
            display_name: None,
            subtitle: None,
            avatar_ext: None,
        })
    }

    /// Save encrypted user profile to meta/profile.enc (atomic write).
    /// Does NOT modify settings.json. Caller is responsible for stripping
    /// identity fields from plaintext settings if needed.
    pub fn save_profile(
        &self,
        profile: &crate::vault::manifest::UserProfile,
    ) -> Result<(), BaluardError> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_profile_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("profile key derivation: {e}")))?;
        let json = serde_json::to_vec(profile)
            .map_err(|e| VaultError::Metadata(format!("profile serialization: {e}")))?;
        let enc_path = self.path.join("meta/profile.enc");
        self.encrypt_and_write_meta(&key, &json, &enc_path, unlocked.current_epoch)?;
        Ok(())
    }

    /// Save profile AND strip identity fields from plaintext settings.json.
    /// Used by migration and crash-window cleanup where caller owns the settings state.
    pub fn save_profile_and_strip_settings(
        &self,
        profile: &crate::vault::manifest::UserProfile,
    ) -> Result<(), BaluardError> {
        self.save_profile(profile)?;
        // A failed settings read must not become a default-shaped
        // overwrite: the strip step would erase every stored field.
        let mut settings = self.get_settings()?;
        settings.display_name = None;
        settings.subtitle = None;
        settings.avatar_ext = None;
        self.save_settings(&settings)?;
        Ok(())
    }

    // ── Locale ──

    /// Save plaintext locale to meta/locale.
    /// This file is readable before vault unlock (login screen needs language).
    /// Save the language pref to the plaintext settings-pub.json (the pre-unlock
    /// display-prefs file). Merges with any existing theme value so we don't
    /// clobber it. Replaces the old meta/locale sidecar (2026-06-26).
    pub fn save_locale(&self, lang: &str) -> Result<(), BaluardError> {
        let path = self.path.join("meta/settings-pub.json");
        // Merge with the existing pub prefs (theme, the S2 space shape
        // flag) instead of rebuilding the object.
        let mut json: serde_json::Value = std::fs::read_to_string(&path)
            .ok()
            .and_then(|data| serde_json::from_str(&data).ok())
            .unwrap_or_else(|| serde_json::json!({}));
        json["lang"] = serde_json::json!(lang);
        let body = serde_json::to_string_pretty(&json)
            .map_err(|e| VaultError::Metadata(format!("settings-pub serialization: {e}")))?;
        super::write_vault_file(&path, body.as_bytes())?;
        Ok(())
    }

    /// Load the language pref. Reads from settings-pub.json; falls back to the
    /// legacy meta/locale sidecar during migration.
    pub fn load_locale(&self) -> Option<String> {
        let pub_path = self.path.join("meta/settings-pub.json");
        if let Ok(data) = std::fs::read_to_string(&pub_path)
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&data)
            && let Some(s) = v.get("lang").and_then(|l| l.as_str())
        {
            return Some(s.trim().to_string());
        }
        // Legacy fallback.
        let legacy = self.path.join("meta/locale");
        std::fs::read_to_string(legacy)
            .ok()
            .map(|s| s.trim().to_string())
    }

    // ── Device Activity ──

    /// Load encrypted device activity index from meta/activity.enc.
    /// Falls back to plaintext meta/device_activity.json (legacy).
    pub fn load_activity_enc(
        &self,
    ) -> Result<crate::device_manager::DeviceActivityIndex, BaluardError> {
        // Sync engine writes plaintext device_activity.json after every commit.
        // If it exists, re-encrypt it (fresh data) before reading .enc.
        let json_path = self.path.join("meta/device_activity.json");
        if json_path.exists() {
            let fresh = crate::device_manager::DeviceActivityIndex::read(&self.path);
            if !fresh.devices.is_empty() {
                let _ = self.save_activity_enc(&fresh);
            }
            return Ok(fresh);
        }

        let enc_path = self.path.join("meta/activity.enc");
        if enc_path.exists() {
            let unlocked = match &self.state {
                VaultState::Unlocked(u) => u,
                VaultState::Locked => return Err(VaultError::Locked.into()),
            };
            let key = hkdf_derive::derive_activity_key(unlocked.root()?.as_bytes())
                .map_err(|e| VaultError::Metadata(format!("activity key derivation: {e}")))?;
            let data = std::fs::read(&enc_path)?;
            let envelope = crate::vault::envelope::deserialize(&data)?;
            let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
            let index: crate::device_manager::DeviceActivityIndex =
                serde_json::from_slice(&decrypted)
                    .map_err(|e| VaultError::Metadata(format!("activity decrypt parse: {e}")))?;
            return Ok(index);
        }
        // No data at all
        Ok(crate::device_manager::DeviceActivityIndex::new())
    }

    /// Save encrypted device activity index to meta/activity.enc (atomic write).
    /// Does NOT modify plaintext device_activity.json (sync engine may still write it).
    pub(crate) fn save_activity_enc(
        &self,
        index: &crate::device_manager::DeviceActivityIndex,
    ) -> Result<(), BaluardError> {
        let unlocked = match &self.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_activity_key(unlocked.root()?.as_bytes())
            .map_err(|e| VaultError::Metadata(format!("activity key derivation: {e}")))?;
        let json = serde_json::to_vec(index)
            .map_err(|e| VaultError::Metadata(format!("activity serialization: {e}")))?;
        let enc_path = self.path.join("meta/activity.enc");
        self.encrypt_and_write_meta(&key, &json, &enc_path, unlocked.current_epoch)?;
        // Remove legacy plaintext
        let json_path = self.path.join("meta/device_activity.json");
        if json_path.exists() {
            let _ = std::fs::remove_file(&json_path);
        }
        Ok(())
    }

    // ── Generator History ──

    fn adopt_rekey_txn_root(
        &self,
        hw_ck_out: &mut Option<zeroize::Zeroizing<[u8; 32]>>,
        privs_ck: &(DevicePrivKeys, Option<zeroize::Zeroizing<[u8; 32]>>),
    ) -> Result<Option<RootKey>, BaluardError> {
        let epoch = self.determine_current_epoch();
        if epoch == 0 {
            return Ok(None);
        }
        // S3-7b: on a team-shape vault a member device must never adopt
        // Root Key material, even from a stale pre-flip transaction.
        if crate::vault::space_meta::shape_flipped(&self.path)
            && !self.spaces().device_maps_to_admin(self.device_id)
        {
            return Ok(None);
        }
        let txn_path = self.path.join(format!("meta/rekey/{epoch}.txn"));
        let Ok(txn_json) = std::fs::read_to_string(&txn_path) else {
            return Ok(None);
        };
        let tx: crate::keys::rotation::RekeyTransaction = match serde_json::from_str(&txn_json) {
            Ok(tx) => tx,
            Err(e) if e.to_string().contains("update Baluard") => {
                return Err(CryptoError::HybridWrapRequiresUpdate.into());
            }
            Err(_) => return Ok(None),
        };
        if tx.new_epoch != epoch {
            return Ok(None);
        }
        let Some(entry) = tx
            .wrapped_root_keys
            .iter()
            .find(|e| e.device_id == self.device_id)
        else {
            return Ok(None);
        };
        hpke_wrap::validate_suite_supported(entry.suite)?;
        let (privs, ck) = privs_ck;
        *hw_ck_out = ck.clone();
        let Ok(unwrapped) = hpke_wrap::unwrap_for_recipient(
            entry.suite,
            &entry.ephemeral_public,
            &entry.encrypted_key,
            &entry.tag,
            &privs.x25519,
            privs.hybrid.as_deref().map(|s| &s[..]),
            &format!("keywrap:rotation:{epoch}"),
        ) else {
            return Ok(None);
        };
        let Ok(rk_bytes): Result<[u8; 64], _> = unwrapped.as_slice().try_into() else {
            return Ok(None);
        };
        let rk = RootKey::from_bytes(rk_bytes);
        if self.verify_root_key(&rk).is_err() {
            return Ok(None);
        }

        // Persist the adopted wrap so the next unlock takes the fast path.
        // Re-wrap the root key under "root-key-keywrap" so attempt_unwrap
        // can decrypt it without requiring meta/rekey/<epoch>.txn.
        let pub_x25519 = x25519_dalek::PublicKey::from(&privs.x25519);
        let hybrid_pub = privs
            .hybrid
            .as_deref()
            .and_then(|seed| hpke_wrap::hybrid_public_from_seed(seed).ok());
        if super::keywrap::write_device_keywrap(
            &self.path,
            self.device_id,
            &rk,
            &pub_x25519,
            hybrid_pub.as_deref(),
        )
        .is_err()
        {
            return Ok(None);
        }
        Ok(Some(rk))
    }

    /// Verify root key by decrypting the Root Key canary.
    /// The canary is stored at vault creation as AES-256-GCM("baluard-rk-ok")
    /// encrypted with a key derived from Root Key.
    fn verify_root_key(&self, root_key: &RootKey) -> Result<(), BaluardError> {
        let canary_path = self.path.join("meta/rk-canary.enc");
        if !canary_path.exists() {
            // No canary (legacy vault). Fall back to first-cipher check.
            return self.verify_root_key_fallback(root_key);
        }

        let canary_data = std::fs::read(&canary_path)
            .map_err(|e| VaultError::Metadata(format!("reading rk canary: {e}")))?;
        super::canary::verify_rk_canary(root_key, &canary_data)?;
        Ok(())
    }

    /// Fallback: verify root key by decrypting the first existing cipher.
    /// Only used for legacy vaults without `meta/rk-canary.enc`.
    fn verify_root_key_fallback(&self, root_key: &RootKey) -> Result<(), BaluardError> {
        let cipher_ids = self.ciphers().list_cipher_ids()?;
        if cipher_ids.is_empty() {
            // Empty vault with no RK canary: cannot verify root key.
            // Refuse unlock rather than accept any key silently.
            return Err(VaultError::Corrupt(
                "vault has no ciphers and no root key canary. Re-initialize vault.".into(),
            )
            .into());
        }

        // S3-7c review F11: the Root Key verifies flat ciphers directly
        // and collection ciphers via the SGK unwrap of the collection's
        // content key. Scan until one canary decrypts; a wrong password
        // fails everything.
        let epoch = self.determine_current_epoch();
        let sgk = crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(root_key, epoch);
        for canary_id in &cipher_ids {
            let Some(file_path) = self.ciphers().cipher_file_path(*canary_id) else {
                continue;
            };
            let Ok(envelope_bytes) = std::fs::read(&file_path) else {
                continue;
            };
            let file = crate::vault::cipher::CipherFile {
                id: *canary_id,
                envelope_bytes,
            };
            let item_key = match self.ciphers().cipher_domain(&file_path) {
                CipherDomain::Collection(dir) => {
                    let Some(cid) = self.ciphers().collection_id_for_dir(&dir) else {
                        continue;
                    };
                    let (collection, _) =
                        match crate::vault::collections::open_collection(&self.path, &sgk, &cid) {
                            Ok(pair) => pair,
                            Err(_) => continue,
                        };
                    let Ok(ck) = crate::vault::collections::unwrap_ck(&collection, &sgk) else {
                        continue;
                    };
                    let Ok(envelope) = crate::vault::envelope::deserialize(&file.envelope_bytes)
                    else {
                        continue;
                    };
                    crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                        &ck,
                        *canary_id,
                        envelope.header.key_epoch,
                    )
                }
                _ => CiphersView::derive_item_key_from_root(root_key, *canary_id, epoch),
            };
            if crate::vault::cipher::decrypt_cipher(self.vault_id, *canary_id, &file, &item_key)
                .is_ok()
            {
                return Ok(());
            }
        }
        Err(
            VaultError::Corrupt("master password incorrect (root key verification failed)".into())
                .into(),
        )
    }

    pub fn current_epoch(&self) -> Option<u64> {
        match &self.state {
            VaultState::Unlocked(u) => Some(u.current_epoch),
            VaultState::Locked => None,
        }
    }

    /// Enrollment-proof verifier for this vault's current Root Key epoch
    /// (self-proving roster extension). None while locked.
    pub fn enroll_verify_key(&self) -> Option<crate::sync::engine::EnrollVerifyKey> {
        let epoch = self.current_epoch()?;
        match &self.state {
            VaultState::Unlocked(u) => {
                let root = u.root_key.as_ref()?;
                crate::sync::engine::EnrollVerifyKey::from_root_key(root.as_bytes(), epoch).ok()
            }
            VaultState::Locked => None,
        }
    }

    pub fn verify_master_password(&self, master_password: &str) -> Result<bool, BaluardError> {
        if self.path.join("meta/member-unlock.json").exists() {
            crate::vault::canary::verify_member_unlock_canary(
                &self.path,
                self.device_id,
                master_password,
            )?;
            return Ok(true);
        }
        let canary_path = self.path.join("meta/kek-canary.enc");
        if !canary_path.exists() {
            return Ok(false);
        }
        let canary = std::fs::read(&canary_path)
            .map_err(|e| VaultError::Metadata(format!("reading kek canary: {e}")))?;
        let kek = Zeroizing::new(kdf::derive_kek(master_password, &self.kdf_params)?);
        let session_key = hkdf_derive::derive_session_key(&kek)?;
        crate::vault::canary::verify_kek_canary(&session_key, &canary)?;
        Ok(true)
    }

    pub(crate) fn find_device_id(path: &Path) -> Result<Uuid, BaluardError> {
        let keywrap_dir = path.join("meta/keywrap");
        if !keywrap_dir.exists() {
            return Err(VaultError::NotInitialized.into());
        }

        let mut candidates = Vec::new();
        for entry in std::fs::read_dir(&keywrap_dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(id_str) = name.strip_suffix(".json")
                && let Ok(id) = Uuid::parse_str(id_str)
            {
                candidates.push(id);
            }
        }

        if candidates.is_empty() {
            return Err(VaultError::NotFound("no keywrap files found".into()).into());
        }

        // 1. Direct local device identity from meta/device-id or device-privkey.json
        if let Some(local_id) = crate::vault::device_privkey::read_device_id(path) {
            if candidates.contains(&local_id) {
                return Ok(local_id);
            }
            // S1a-2: a pending member device (introduced, awaiting the
            // approval keywrap) records a local identity that is not yet
            // in the keywrap directory. Keep it — the approval commit
            // ships the keywrap and unlock proceeds then. Never adopt
            // another device's id over a recorded local identity.
            return Ok(local_id);
        }

        // F1 fix: match local device public key against devices.json registry per device
        let registry_path = path.join("meta/devices.json");
        let registry: Option<DeviceRegistry> = if registry_path.exists() {
            std::fs::read_to_string(&registry_path)
                .ok()
                .and_then(|json| serde_json::from_str(&json).ok())
        } else {
            None
        };

        for candidate in &candidates {
            // C1: discovery runs pre-unlock (no seal key); the sealed file
            // arm fails closed, so only keyring-backed candidates can be
            // confirmed here. Single-keywrap fallback below still covers
            // keystore-less vaults.
            if let Ok(privkeys) = load_device_privkeys(path, *candidate, None) {
                let pub_key = x25519_dalek::PublicKey::from(&privkeys.x25519);
                let local_pub_hex = hex::encode(pub_key.as_bytes());
                if let Some(ref reg) = registry {
                    if let Some(device_rec) = reg.devices.get(candidate)
                        && device_rec.encryption_public_key == local_pub_hex
                    {
                        let _ = crate::vault::device_privkey::write_device_id(path, *candidate);
                        return Ok(*candidate);
                    }
                } else if candidates.len() == 1 {
                    let _ = crate::vault::device_privkey::write_device_id(path, *candidate);
                    return Ok(*candidate);
                }
            }
        }

        // Fallback: candidate where load_device_privkeys succeeds
        for candidate in &candidates {
            if load_device_privkeys(path, *candidate, None).is_ok() {
                let _ = crate::vault::device_privkey::write_device_id(path, *candidate);
                return Ok(*candidate);
            }
        }

        // Fallback for single keywrap file: a key-less clone cannot prove
        // ownership of this candidate, so return the id for pre-unlock
        // open logic but never persist a foreign identity into
        // meta/device-id (BL0007). The remote-enroll approval writes the
        // real id after it seals this device's own privkey.
        if candidates.len() == 1 {
            return Ok(candidates[0]);
        }

        Err(VaultError::NotFound("matching device keywrap not found for this device".into()).into())
    }

    /// Reconstruct the passphrase-mode identity derivation params from
    /// meta/identity-meta.json. The contract with the writer (creation.rs)
    /// is pinned by a round-trip test: memory_kib/time_cost from the row,
    /// salt from salt_hex, parallelism always 1, argon2id only.
    pub(crate) fn identity_passphrase_params(
        meta: &serde_json::Value,
    ) -> Option<crate::types::KdfParams> {
        // Absent kdf means a pre-field identity (argon2id).
        if let Some(alg) = meta["kdf"].as_str()
            && alg != "argon2id"
        {
            eprintln!(
                "warning: identity sealed under key derivation not supported by this app version ({alg})"
            );
            return None;
        }
        let salt = meta["salt_hex"]
            .as_str()
            .and_then(|s| hex::decode(s).ok())
            .unwrap_or_default();
        Some(crate::types::KdfParams {
            vault_id: None,
            kdf: crate::types::KdfKind::Argon2id,
            profile: crate::types::KdfProfile::MobileLow,
            memory_kib: meta["memory_kib"].as_u64().unwrap_or(8192) as u32,
            time_cost: meta["time_cost"].as_u64().unwrap_or(3) as u32,
            parallelism: 1,
            salt,
        })
    }

    pub fn resolve_vault_id(kdf_params: &KdfParams) -> Uuid {
        // A stored random id survives salt rotation; deriving from the salt
        // would invalidate every AAD in the vault when only the salt moved.
        if let Some(id) = kdf_params.vault_id {
            return id;
        }
        // Derive a stable UUID from the KDF salt (pre-field vaults)
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"baluard-vault-id-v1");
        hasher.update(&kdf_params.salt);
        let hash = hasher.finalize();
        Uuid::from_bytes(hash[..16].try_into().unwrap())
    }

    /// Derive the vault_id from on-disk KDF params without fully opening
    /// the vault. Used by callers (e.g. daemon biometric status, which runs
    /// while the vault is locked) that need a stable per-vault identity to
    /// namespace per-vault keychain entries.
    pub fn vault_id_for_path(path: &Path) -> Result<Uuid, BaluardError> {
        let kdf_path = path.join("meta/kdf-params.json");
        let kdf_json = std::fs::read_to_string(&kdf_path)
            .map_err(|e| VaultError::Metadata(format!("reading kdf params: {e}")))?;
        let kdf_params = kdf::parse_kdf_params(&kdf_json)?;
        Ok(Self::resolve_vault_id(&kdf_params))
    }

    // ── Rate limiting ──

    /// Check if too many failed unlock attempts have occurred.
    /// Exponential backoff: after N failures, wait 2^(N-5) seconds.
    /// First 5 attempts: no delay. After that: 1s, 2s, 4s, 8s, ...
    ///
    /// **Note**: This is a soft deterrent, not hard brute-force protection.
    /// The counter is stored in `meta/kdf-attempts.json` which can be deleted
    /// by any process with write access. Argon2id provides the real defense.
    fn check_attempt_rate_limit(&self) -> Result<(), BaluardError> {
        let path = self.path.join("meta/kdf-attempts.json");
        if !path.exists() {
            return Ok(());
        }

        let data = std::fs::read_to_string(&path)
            .map_err(|e| VaultError::Metadata(format!("reading attempts: {e}")))?;
        let info: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| VaultError::Corrupt(format!("attempts json: {e}")))?;
        let count = info["failed_count"].as_u64().unwrap_or(0);
        let last_ts = info["last_failed_at"].as_u64().unwrap_or(0);

        if count > 5 {
            let delay_secs = 1u64 << (count - 5).min(10); // cap at 2^10 = 1024s
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now.saturating_sub(last_ts) < delay_secs {
                return Err(VaultError::Corrupt(format!(
                    "too many failed attempts, wait {} seconds",
                    delay_secs - (now - last_ts)
                ))
                .into());
            }
        }
        Ok(())
    }

    fn record_failed_attempt(&self) -> Result<(), BaluardError> {
        let path = self.path.join("meta/kdf-attempts.json");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let (count, _) = if path.exists() {
            let data = std::fs::read_to_string(&path)
                .map_err(|e| VaultError::Metadata(format!("reading attempts: {e}")))?;
            let info: serde_json::Value = serde_json::from_str(&data).unwrap_or_default();
            (info["failed_count"].as_u64().unwrap_or(0), 0u64)
        } else {
            (0, 0)
        };

        let record = serde_json::json!({
            "failed_count": count + 1,
            "last_failed_at": now,
        });
        std::fs::write(
            &path,
            serde_json::to_string_pretty(&record)
                .map_err(|e| VaultError::Corrupt(format!("attempts serialize: {e}")))?
                .as_bytes(),
        )?;
        set_owner_only(&path)?;
        Ok(())
    }

    fn clear_failed_attempts(&self) -> Result<(), BaluardError> {
        let path = self.path.join("meta/kdf-attempts.json");
        if path.exists() {
            std::fs::remove_file(&path)?;
        }
        Ok(())
    }

    /// Determine the current key epoch from existing vault data.
    pub(crate) fn determine_current_epoch(&self) -> u64 {
        // Try RK canary first (has key_epoch)
        let rk_path = self.path.join("meta/rk-canary.enc");
        if rk_path.exists()
            && let Ok(data) = std::fs::read(&rk_path)
            && let Ok(envelope) = crate::vault::envelope::deserialize(&data)
        {
            return envelope.header.key_epoch;
        }
        // Try first cipher envelope
        if let Ok(ids) = self.ciphers().list_cipher_ids()
            && let Some(first_id) = ids.first()
            && let Some(file_path) = self.ciphers().cipher_file_path(*first_id)
            && let Ok(data) = std::fs::read(&file_path)
            && let Ok(envelope) = crate::vault::envelope::deserialize(&data)
        {
            return envelope.header.key_epoch;
        }
        // Default: epoch 1
        1
    }

    // ── Key Rotation (MISS-1 + MISS-2) ──

    /// Full root key rotation for single-device vaults.
    ///
    /// Atomic rotation with staged writes:
    /// 1. Generate new Root Key
    /// 2. Re-encrypt all ciphers (active + trash) to .tmp files
    /// 3. Update RK canary with new Root Key
    /// 4. Write new keywrap files for every enrolled device
    /// 5. Rename all .tmp -> final (single pass)
    /// 6. Transition epoch via DeviceManager lifecycle
    /// 7. Zeroize old Root Key
    ///
    /// After this, the old Root Key cannot decrypt any cipher.
    /// Forward secrecy is achieved.
    pub(crate) fn record_integrity(&self, object_id: &str, seq: u64) {
        let Ok(mut manifest) = crate::integrity::IntegrityManifest::load(&self.path) else {
            return;
        };
        // R5: cache-first so a security-key session never taps per save;
        // a cold process pays one derive here and warms the cache.
        let signing_key = match cached_device_signing_key(&self.path, self.device_id) {
            Some(key) => key,
            None => {
                let seal_key = self.devkey_seal();
                let Ok(privkeys) =
                    load_device_privkeys(&self.path, self.device_id, seal_key.as_deref())
                else {
                    return;
                };
                cache_device_signing_key(&self.path, self.device_id, &privkeys);
                privkeys.ed25519
            }
        };
        if manifest
            .record(object_id, seq, &self.device_id.to_string(), &signing_key)
            .is_err()
        {
            return;
        }
        if manifest.save(&self.path).is_err() {
            // intentionally ignored: this is the last step, fall through
        }
    }
    /// H3 fix: Remove integrity checkpoint on cipher delete.
    /// Prevents false rollback alarms for legitimately deleted entries.
    pub(crate) fn remove_integrity(&self, object_id: &str) {
        let Ok(mut manifest) = crate::integrity::IntegrityManifest::load(&self.path) else {
            return;
        };
        manifest.checkpoints.remove(object_id);
        let _ = manifest.save(&self.path);
    }
}

/// RAII guard: on drop (still armed — i.e. the rotation failed or panicked),
/// sweeps all .tmp files in the vault dirs but KEEPS the rotation-pending
/// marker so `VaultHandle::open` warns that a rotation did not complete.
pub(crate) fn remove_tmp_files(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "tmp") {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

/// Remove .tmp files in a directory tree recursively.
pub(crate) fn remove_tmp_files_recursive(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                remove_tmp_files_recursive(&p);
            } else if p.extension().is_some_and(|e| e == "tmp") {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
}

// ── Keyring-backed device private key storage ──

/// Device private key material (X25519 + Ed25519 + optional PQ-1 hybrid X-Wing seed).
pub(crate) struct DevicePrivKeys {
    pub(crate) x25519: x25519_dalek::StaticSecret,
    pub(crate) ed25519: ed25519_dalek::SigningKey,
    pub(crate) hybrid: Option<zeroize::Zeroizing<[u8; 32]>>,
    /// PQ-2 (ADR 0117): ML-DSA-65 signing seed. Stored but only published
    /// to the roster once the vault entered PQ signing mode.
    pub(crate) mldsa65: Option<zeroize::Zeroizing<[u8; 32]>>,
}

/// Load device private keys: injected keystore first (mobile), then the
/// sealed device-privkey file. The file is the durable source of truth.
/// The OS keyring is deliberately NOT consulted on this path: a locked
/// Secret Service collection answers with an interactive prompt, and a
/// headless daemon or autostarted unlock would block forever inside a
/// dbus poll — the old code ignored keyring errors but not freezes.
/// Persist a freshly minted hybrid seed into the keystore's device-keyed
/// JSON slots and report success only after a read-back parse proves the
/// seed is durable. The per-device record (not a global slot) is the
/// write target: a global key would collide across vaults sharing one
/// mobile keystore.
pub(crate) fn store_keystore_hybrid_seed(
    keystore: &std::sync::Arc<dyn crate::vault::creation::SecureKeystore>,
    device_id: Uuid,
    privs: &DevicePrivKeys,
    seed: &[u8; 32],
    mldsa65_seed: Option<&[u8; 32]>,
) -> Option<Vec<u8>> {
    let mut doc = serde_json::json!({
        "x25519_private": hex::encode(privs.x25519.to_bytes()),
        "ed25519_private": hex::encode(privs.ed25519.to_bytes()),
        "hybrid_private": hex::encode(seed),
    });
    if let Some(m) = mldsa65_seed {
        doc["mldsa65_private"] = serde_json::Value::String(hex::encode(m));
    }
    let payload = zeroize::Zeroizing::new(serde_json::to_vec(&doc).ok()?);
    super::device_privkey::zeroize_json_strings(&mut doc);
    let id_slot = device_id.to_string();
    let paired_slot = format!("device:{device_id}");
    if keystore.store_secret(&id_slot, &payload).is_err()
        || keystore.store_secret(&paired_slot, &payload).is_err()
    {
        return None;
    }
    let durable = keystore
        .get_secret(&id_slot)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| parse_privkey_json(&s).ok())
        .is_some_and(|k| k.hybrid.as_deref() == Some(seed));
    if !durable {
        return None;
    }
    hpke_wrap::hybrid_public_from_seed(seed).ok()
}

pub(crate) fn load_device_privkeys(
    vault_path: &Path,
    device_id: Uuid,
    seal_key: Option<&[u8; 32]>,
) -> Result<DevicePrivKeys, BaluardError> {
    load_device_privkeys_with_ck(vault_path, device_id, seal_key).map(|(keys, _)| keys)
}

type DevicePrivKeysRead = (DevicePrivKeys, Option<zeroize::Zeroizing<[u8; 32]>>);

/// `load_device_privkeys` plus the hw content key when the device file
/// was v2-hw: identity re-binding derives from the SAME chip assertion
/// instead of paying a second tap.
pub(crate) fn load_device_privkeys_with_ck(
    vault_path: &Path,
    device_id: Uuid,
    seal_key: Option<&[u8; 32]>,
) -> Result<DevicePrivKeysRead, BaluardError> {
    // 0. Consult SecureKeystore (mobile/injected only — BL0126: on
    // desktop the global keystore serves identity sealing; device keys
    // stay in the sealed file so a later keyring-less session cannot
    // re-mint seeds behind the published keywrap).
    if cfg!(any(target_os = "android", target_os = "ios"))
        && let Some(keystore) = crate::vault::creation::get_global_keystore()
        && let Ok(bytes) = keystore
            .get_secret(&device_id.to_string())
            .or_else(|_| keystore.get_secret(&format!("device:{device_id}")))
            .or_else(|_| keystore.get_secret("device_x25519_secret"))
        && let Ok(json) = String::from_utf8(bytes)
        && let Ok(mut keys) = parse_privkey_json(&json)
    {
        if keys.hybrid.is_none()
            && let Ok(seed_bytes) = keystore.get_secret("device_hybrid_seed")
            && let Ok(arr) = <[u8; 32]>::try_from(seed_bytes.as_slice())
        {
            keys.hybrid = Some(zeroize::Zeroizing::new(arr));
        }
        cache_device_signing_key(vault_path, device_id, &keys);
        return Ok((keys, None));
    }

    // 1. The device-privkey file. Since the C1 fix the file is an
    // AES-256-GCM envelope sealed under a KEK-derived subkey; legacy
    // plaintext (phrase-flow writes, pre-seal vaults) is still readable
    // here and gets re-sealed lazily on the next successful unlock.
    let privkey_path = vault_path.join("meta/device-privkey.json");
    if privkey_path.exists() {
        let (json, ck) =
            crate::vault::device_privkey::read_privkey_file_with_ck(&privkey_path, seal_key)?;
        let keys = parse_privkey_json(&json)?;
        cache_device_signing_key(vault_path, device_id, &keys);
        return Ok((keys, ck));
    }

    Err(VaultError::NotFound("device private key not found".into()).into())
}

type DeviceKeyCache =
    std::sync::Mutex<std::collections::HashMap<(PathBuf, Uuid), zeroize::Zeroizing<[u8; 32]>>>;

static DEVICE_SIGNING_KEYS: std::sync::OnceLock<DeviceKeyCache> = std::sync::OnceLock::new();

/// Byte snapshots of every identity artifact rotate_seal_key rebinds, so
/// change_master_password can roll them back with the device file.
pub(crate) fn identity_artifact_snapshots(
    vault_path: &Path,
    device_id: Uuid,
) -> Vec<(PathBuf, Vec<u8>)> {
    let mut paths = vec![
        vault_path.join("meta/member-unlock.json"),
        vault_path.join("meta/identity.enc"),
    ];
    if let Some(member) = crate::vault::members::member_id_for_device(vault_path, device_id) {
        paths.push(
            vault_path
                .join(crate::vault::members::MEMBERS_DIR)
                .join(member.to_string())
                .join("identity.enc"),
        );
    }
    paths
        .into_iter()
        .filter(|p| p.exists())
        .filter_map(|p| std::fs::read(&p).ok().map(|b| (p, b)))
        .collect()
}

pub(crate) fn cache_device_signing_key(vault_path: &Path, device_id: Uuid, keys: &DevicePrivKeys) {
    DEVICE_SIGNING_KEYS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .expect("device signing key cache")
        .insert(
            (vault_path.to_path_buf(), device_id),
            zeroize::Zeroizing::new(keys.ed25519.to_bytes()),
        );
}

pub fn cached_device_signing_key(
    vault_path: &Path,
    device_id: Uuid,
) -> Option<ed25519_dalek::SigningKey> {
    DEVICE_SIGNING_KEYS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .expect("device signing key cache")
        .get(&(vault_path.to_path_buf(), device_id))
        .map(|bytes| ed25519_dalek::SigningKey::from_bytes(bytes))
}

pub(crate) fn clear_cached_device_signing_key(vault_path: &Path, device_id: Uuid) {
    DEVICE_SIGNING_KEYS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .expect("device signing key cache")
        .remove(&(vault_path.to_path_buf(), device_id));
}

/// Drop every signing key cached for a vault whose runtime session ended.
pub fn clear_cached_device_signing_keys_for_vault(vault_path: &Path) {
    DEVICE_SIGNING_KEYS
        .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .expect("device signing key cache")
        .retain(|(path, _), _| path != vault_path);
}

/// Parse device private keys from JSON string.
pub(crate) fn parse_privkey_json(json: &str) -> Result<DevicePrivKeys, BaluardError> {
    let data: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| VaultError::Corrupt(format!("privkey json: {e}")))?;

    let mut x_bytes = hex::decode(data["x25519_private"].as_str().unwrap_or(""))
        .map_err(|e| VaultError::Corrupt(format!("x25519 hex: {e}")))?;
    let x_arr: [u8; 32] = x_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Corrupt("invalid x25519 key length".into()))?;
    x_bytes.zeroize();

    let mut ed_bytes = hex::decode(data["ed25519_private"].as_str().unwrap_or(""))
        .map_err(|e| VaultError::Corrupt(format!("ed25519 hex: {e}")))?;
    let ed_arr: [u8; 32] = ed_bytes
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Corrupt("invalid ed25519 key length".into()))?;
    ed_bytes.zeroize();

    let mut hybrid_arr = None;
    if let Some(h) = data["hybrid_private"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        let mut h_bytes =
            hex::decode(h).map_err(|e| VaultError::Corrupt(format!("hybrid hex: {e}")))?;
        let arr: [u8; 32] = h_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Corrupt("invalid hybrid key length".into()))?;
        h_bytes.zeroize();
        hybrid_arr = Some(zeroize::Zeroizing::new(arr));
    }

    let mut mldsa_arr = None;
    if let Some(m) = data["mldsa65_private"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
    {
        let mut m_bytes =
            hex::decode(m).map_err(|e| VaultError::Corrupt(format!("mldsa65 hex: {e}")))?;
        let arr: [u8; 32] = m_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Corrupt("invalid mldsa65 seed length".into()))?;
        m_bytes.zeroize();
        mldsa_arr = Some(zeroize::Zeroizing::new(arr));
    }

    Ok(DevicePrivKeys {
        x25519: x25519_dalek::StaticSecret::from(x_arr),
        ed25519: ed25519_dalek::SigningKey::from_bytes(&ed_arr),
        hybrid: hybrid_arr,
        mldsa65: mldsa_arr,
    })
}

impl VaultHandle {
    /// Wave PQ-1 lazy migration on unlock: mint an X-Wing hybrid keypair if
    /// missing from `device-privkey.json` / keystore, publish its public key to
    /// `meta/devices.json` and the bound member record, record local sticky
    /// ratchet state, and upgrade this device's own `meta/keywrap/{id}.json`
    /// to hybrid wrapping.
    pub(crate) fn ensure_device_hybrid_keys_on_unlock(&mut self) {
        let VaultState::Unlocked(unlocked) = &self.state else {
            return;
        };
        let devkey_seal = unlocked.devkey_seal.clone();
        let root_key = unlocked.root_key.clone();
        let ident_hybrid_hex: Option<String> = unlocked
            .identity
            .as_ref()
            .map(|id| hex::encode(id.hybrid_wrapping_pub_bytes()));

        if !self.path.join("meta/devices.json").exists() {
            return;
        }
        if !self
            .device_manager
            .registry
            .devices
            .contains_key(&self.device_id)
        {
            return;
        }

        let privkey_path = self.path.join("meta/device-privkey.json");
        let mut hybrid_pub_opt: Option<Vec<u8>> = None;
        let mut classic_pub_opt: Option<x25519_dalek::PublicKey> = None;
        // PQ-2: this device's freshly stored ML-DSA-65 (seed, verifying key)
        // once durability is proven. Publication to the roster is gated on
        // the vault having entered PQ signing mode.
        let mut mldsa65_local: Option<(
            zeroize::Zeroizing<[u8; 32]>,
            [u8; crate::crypto::pq_sig::MLDSA65_VK_LEN],
        )> = None;

        // 1. Keystore path (mobile/injected only; see
        // load_device_privkeys_with_ck step 0).
        if cfg!(any(target_os = "android", target_os = "ios"))
            && let Some(keystore) = crate::vault::creation::get_global_keystore()
            && let Ok(privs) = load_device_privkeys(&self.path, self.device_id, Some(&devkey_seal))
        {
            classic_pub_opt = Some(x25519_dalek::PublicKey::from(&privs.x25519));
            if let Some(seed) = privs.hybrid.as_deref() {
                hybrid_pub_opt = hpke_wrap::hybrid_public_from_seed(seed).ok();
                // PQ-1-era vaults already store the hybrid seed; mint the
                // PQ-2 signing seed beside it when missing.
                if privs.mldsa65.is_none()
                    && let Some(keystore) = crate::vault::creation::get_global_keystore()
                    && let Some(mldsa_seed) = privs.mldsa65.clone().or_else(|| {
                        let mut m = [0u8; 32];
                        getrandom::fill(&mut m).ok()?;
                        Some(zeroize::Zeroizing::new(m))
                    })
                {
                    store_keystore_hybrid_seed(
                        &keystore,
                        self.device_id,
                        &privs,
                        seed,
                        Some(&mldsa_seed),
                    );
                }
            } else {
                let mut raw = [0u8; 32];
                if getrandom::fill(&mut raw).is_ok() {
                    let seed = zeroize::Zeroizing::new(raw);
                    raw.zeroize();
                    // Mint the PQ-2 signing seed in the same write so one
                    // keystore record carries both PQ secrets.
                    let mldsa_seed = privs.mldsa65.clone().or_else(|| {
                        let mut m = [0u8; 32];
                        getrandom::fill(&mut m).ok()?;
                        Some(zeroize::Zeroizing::new(m))
                    });
                    // Publish the hybrid key only after the seed is
                    // proven durable: a failed keystore write followed by
                    // publishing the pubkey would strand the next unlock
                    // with a hybrid wrap no key can open.
                    hybrid_pub_opt = store_keystore_hybrid_seed(
                        &keystore,
                        self.device_id,
                        &privs,
                        &seed,
                        mldsa_seed.as_deref(),
                    );
                    if hybrid_pub_opt.is_some()
                        && let Some(ms) = mldsa_seed
                        && let Ok(vk) = crate::crypto::pq_sig::mldsa65_vk_from_seed(&ms)
                    {
                        mldsa65_local = Some((ms, vk));
                    }
                }
            }
        }

        // 2. Sealed device-privkey.json path.
        if hybrid_pub_opt.is_none()
            && privkey_path.exists()
            && let Ok(privs) = load_device_privkeys(&self.path, self.device_id, Some(&devkey_seal))
        {
            classic_pub_opt = Some(x25519_dalek::PublicKey::from(&privs.x25519));
            if let Some(seed) = privs.hybrid.as_deref() {
                hybrid_pub_opt = hpke_wrap::hybrid_public_from_seed(seed).ok();
                // PQ-1-era sealed vaults carry the hybrid seed already:
                // add the PQ-2 signing seed beside it when missing.
                if privs.mldsa65.is_none()
                    && matches!(
                        crate::vault::device_privkey::file_kind(&privkey_path),
                        crate::vault::device_privkey::PrivkeyFileKind::Sealed
                            | crate::vault::device_privkey::PrivkeyFileKind::LegacyPlaintext
                    )
                    && let Some(mldsa_seed) = privs.mldsa65.clone().or_else(|| {
                        let mut m = [0u8; 32];
                        getrandom::fill(&mut m).ok()?;
                        Some(zeroize::Zeroizing::new(m))
                    })
                    && matches!(
                        crate::vault::device_privkey::upgrade_privkey_with_hybrid(
                            &privkey_path,
                            &devkey_seal,
                            self.device_id,
                            seed,
                            Some(&mldsa_seed),
                        ),
                        Ok(true)
                    )
                {
                    mldsa65_local = crate::crypto::pq_sig::mldsa65_vk_from_seed(&mldsa_seed)
                        .ok()
                        .map(|vk| (mldsa_seed, vk));
                }
            } else if matches!(
                crate::vault::device_privkey::file_kind(&privkey_path),
                crate::vault::device_privkey::PrivkeyFileKind::Sealed
                    | crate::vault::device_privkey::PrivkeyFileKind::LegacyPlaintext
            ) {
                let mut raw = [0u8; 32];
                if getrandom::fill(&mut raw).is_ok() {
                    let seed = zeroize::Zeroizing::new(raw);
                    raw.zeroize();
                    // PQ-2: mint the signing seed in the same upgrade so
                    // one sealed rewrite carries both PQ secrets.
                    let mldsa_seed = privs.mldsa65.clone().or_else(|| {
                        let mut m = [0u8; 32];
                        getrandom::fill(&mut m).ok()?;
                        Some(zeroize::Zeroizing::new(m))
                    });
                    if matches!(
                        crate::vault::device_privkey::upgrade_privkey_with_hybrid(
                            &privkey_path,
                            &devkey_seal,
                            self.device_id,
                            &seed,
                            mldsa_seed.as_deref(),
                        ),
                        Ok(true)
                    ) {
                        hybrid_pub_opt = hpke_wrap::hybrid_public_from_seed(&seed).ok();
                        if let Some(ms) = mldsa_seed
                            && let Ok(vk) = crate::crypto::pq_sig::mldsa65_vk_from_seed(&ms)
                        {
                            mldsa65_local = Some((ms, vk));
                        }
                    }
                }
            }
        }

        // Surface an already-stored ML-DSA seed so publication can run on
        // later unlocks, not only on the minting unlock.
        if mldsa65_local.is_none()
            && let Ok(privs) = load_device_privkeys(&self.path, self.device_id, Some(&devkey_seal))
            && let Some(ms) = privs.mldsa65.as_deref()
            && let Ok(vk) = crate::crypto::pq_sig::mldsa65_vk_from_seed(ms)
        {
            mldsa65_local = Some((zeroize::Zeroizing::new(*ms), vk));
        }

        let Ok(mut ratchet) = crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.path)
        else {
            return;
        };
        let mut ratchet_changed = false;

        if let Some(hybrid_pub) = hybrid_pub_opt.as_deref() {
            if self
                .device_manager
                .registry
                .devices
                .get(&self.device_id)
                .is_some_and(|e| e.hybrid_encryption_public_key.is_none())
                && matches!(
                    self.device_manager
                        .registry
                        .set_device_hybrid_key(self.device_id, hybrid_pub),
                    Ok(true)
                )
            {
                self.sync_registry_from_device_manager();
                let _ = self.device_manager.auto_save_result();
            }
            ratchet_changed |= ratchet.mark_has_hybrid();
            ratchet_changed |= ratchet.record_hybrid_device(self.device_id);

            // Upgrade own root keywrap if still classic.
            if let (Some(rk), Some(classic_pk)) = (root_key.as_ref(), classic_pub_opt.as_ref()) {
                let kw_path = self
                    .path
                    .join(format!("meta/keywrap/{}.json", self.device_id));
                let needs_kw_upgrade = kw_path.exists()
                    && std::fs::read_to_string(&kw_path)
                        .ok()
                        .and_then(|s| super::keywrap::parse_keywrap_json(&s).ok())
                        .is_some_and(|kw| {
                            !matches!(kw.suite, Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768))
                        });
                if needs_kw_upgrade {
                    let _ = super::keywrap::write_device_keywrap(
                        &self.path,
                        self.device_id,
                        rk,
                        classic_pk,
                        Some(hybrid_pub),
                    );
                }
            }
        }

        // PQ-2 (ADR 0117): publish this device's ML-DSA-65 verifying key
        // once the vault has entered PQ signing mode (an admin ran the PQ
        // upgrade, which sets pq_sig_started_at). Storage happens on every
        // unlock; roster publication only in signing mode so unaudited
        // ml-dsa 0.1.x stays off the default path.
        if let Some((_seed, vk)) = mldsa65_local.as_ref()
            && ratchet.pq_sig_started_at.is_some()
            && self
                .device_manager
                .registry
                .devices
                .get(&self.device_id)
                .is_some_and(|e| e.hybrid_signing_public_key.is_none())
            && matches!(
                self.device_manager
                    .registry
                    .set_pq_signing_public_key(&self.device_id, vk),
                Ok(())
            )
        {
            self.sync_registry_from_device_manager();
            let _ = self.device_manager.auto_save_result();
            ratchet_changed |= ratchet.observe_pq_signing(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
        }

        // Lazily populate MemberFile::identity_hybrid_wrap_pubkey if bound.
        if let Some(ref hybrid_hex) = ident_hybrid_hex
            && let Some(member_id) =
                crate::vault::members::member_id_for_device(&self.path, self.device_id)
        {
            if crate::vault::members::member_file_by_id(&self.path, member_id)
                .is_some_and(|m| m.identity_hybrid_wrap_pubkey.is_none())
            {
                let _ = crate::vault::members::set_member_hybrid_wrap_pubkey(
                    &self.path,
                    self.device_id,
                    hybrid_hex,
                );
            }
            ratchet_changed |= ratchet.mark_has_hybrid();
            ratchet_changed |= ratchet.record_hybrid_member(member_id);
        }

        if ratchet_changed {
            let _ = ratchet.save(&self.path);
        }
    }
}

/// Compare on-disk cipher and trash envelopes against the integrity
/// manifest. Trashed objects are present (a trash move is not a rollback);
/// checkpoints for objects absent from both directories are stale
/// bookkeeping left by pre-fix purges and are dropped in place, so a
/// purge can never park a permanent rollback warning on every open.
/// Returns only the genuine rollbacks (file exists, seq went backward).
fn scan_and_heal_integrity(
    path: &std::path::Path,
    manifest: &mut crate::integrity::IntegrityManifest,
) -> Vec<crate::integrity::RollbackEntry> {
    let mut actual_seqs = HashMap::new();
    // Collection ciphers live one level down (ciphers/<dir>/<id>.enc),
    // so walk subdirectories the same way the sync-side existence check
    // does; a flat read would misread live objects as deleted and heal
    // away their checkpoints.
    for root in ["ciphers", "trash"] {
        let mut stack = vec![path.join(root)];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    stack.push(p);
                    continue;
                }
                let name_str = entry.file_name().to_string_lossy().to_string();
                if name_str.ends_with(".enc") {
                    let object_id = name_str.trim_end_matches(".enc").to_string();
                    if let Ok(data) = std::fs::read(&p)
                        && let Ok(envelope) = crate::vault::envelope::deserialize(&data)
                    {
                        actual_seqs.insert(object_id, envelope.header.update_seq);
                    }
                }
            }
        }
    }
    let rollbacks = manifest.detect_rollback(&actual_seqs);
    let healed: Vec<String> = rollbacks
        .iter()
        .map(|rb| &rb.object_id)
        .filter(|id| !actual_seqs.contains_key(*id))
        .cloned()
        .collect();
    if !healed.is_empty() {
        let mut details = Vec::new();
        for id in &healed {
            if let Some(seq) = manifest.checkpoints.remove(id) {
                details.push(format!("{} (last seq {})", &id[..8], seq.seq));
            }
        }
        let _ = manifest.save(path);
        eprintln!(
            "Cleaned {} stale tracking entries from vault bookkeeping: {}",
            healed.len(),
            details.join(", ")
        );
    }
    rollbacks
        .into_iter()
        .filter(|rb| actual_seqs.contains_key(&rb.object_id))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::CipherInput;
    use crate::types::KdfProfile;
    use crate::vault::cipher;
    use crate::vault::creation;
    use crate::vault::index;
    use serial_test::serial;

    #[test]
    fn integrity_scan_counts_trash_and_heals_absent_checkpoints() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        std::fs::create_dir_all(vault.join("ciphers")).unwrap();
        std::fs::create_dir_all(vault.join("trash")).unwrap();

        let env_at = |seq: u64| {
            crate::vault::envelope::serialize(&crate::types::CipherEnvelope {
                header: crate::types::EnvelopeHeader {
                    version: 2,
                    alg_id: 0x0001,
                    key_epoch: 1,
                    update_seq: seq,
                    tier: None,
                },
                nonce: [0u8; 12],
                aad: Vec::new(),
                ciphertext: Vec::new(),
                tag: [0u8; 16],
            })
            .unwrap()
        };

        let live = "11111111-1111-1111-1111-111111111111";
        let trashed = "22222222-2222-2222-2222-222222222222";
        let ghost = "33333333-3333-3333-3333-333333333333";
        std::fs::write(vault.join("ciphers").join(format!("{live}.enc")), env_at(1)).unwrap();
        std::fs::write(
            vault.join("trash").join(format!("{trashed}.enc")),
            env_at(1),
        )
        .unwrap();

        let checkpoint = |object_id: &str| crate::integrity::Checkpoint {
            object_id: object_id.to_string(),
            seq: 1,
            device_id: "d".into(),
            signature: String::new(),
        };
        let mut manifest = crate::integrity::IntegrityManifest {
            checkpoints: std::collections::BTreeMap::from([
                (live.to_string(), checkpoint(live)),
                (trashed.to_string(), checkpoint(trashed)),
                (ghost.to_string(), checkpoint(ghost)),
            ]),
            last_writer: "d".into(),
        };

        let rollbacks = scan_and_heal_integrity(vault, &mut manifest);
        assert!(
            rollbacks.is_empty(),
            "trash counts as present: {rollbacks:?}"
        );
        assert!(manifest.checkpoints.contains_key(live));
        assert!(manifest.checkpoints.contains_key(trashed));
        assert!(
            !manifest.checkpoints.contains_key(ghost),
            "absent checkpoint heals"
        );

        // A file present but behind its checkpoint is still a real rollback.
        std::fs::write(vault.join("ciphers").join(format!("{live}.enc")), env_at(0)).unwrap();
        let rollbacks = scan_and_heal_integrity(vault, &mut manifest);
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].object_id, live);
    }

    #[test]
    fn integrity_scan_sees_collection_subdirectories() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path();
        let team = vault.join("ciphers").join("team");
        std::fs::create_dir_all(&team).unwrap();

        let env_at = |seq: u64| {
            crate::vault::envelope::serialize(&crate::types::CipherEnvelope {
                header: crate::types::EnvelopeHeader {
                    version: 2,
                    alg_id: 0x0001,
                    key_epoch: 1,
                    update_seq: seq,
                    tier: None,
                },
                nonce: [0u8; 12],
                aad: Vec::new(),
                ciphertext: Vec::new(),
                tag: [0u8; 16],
            })
            .unwrap()
        };

        // A collection cipher must keep its checkpoint: a flat walk would
        // call it absent and heal away live rollback detection.
        let shared = "44444444-4444-4444-4444-444444444444";
        std::fs::write(team.join(format!("{shared}.enc")), env_at(7)).unwrap();
        let checkpoint = crate::integrity::Checkpoint {
            object_id: shared.to_string(),
            seq: 7,
            device_id: "d".into(),
            signature: String::new(),
        };
        let mut manifest = crate::integrity::IntegrityManifest {
            checkpoints: std::collections::BTreeMap::from([(shared.to_string(), checkpoint)]),
            last_writer: "d".into(),
        };

        let rollbacks = scan_and_heal_integrity(vault, &mut manifest);
        assert!(rollbacks.is_empty());
        assert!(
            manifest.checkpoints.contains_key(shared),
            "collection checkpoint must survive the scan"
        );
        // And a genuine collection-cipher rollback is still reported.
        std::fs::write(team.join(format!("{shared}.enc")), env_at(3)).unwrap();
        let rollbacks = scan_and_heal_integrity(vault, &mut manifest);
        assert_eq!(rollbacks.len(), 1);
        assert_eq!(rollbacks[0].object_id, shared);
    }

    #[test]
    fn approve_join_records_wrap_pubkey_from_intro_card() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let expected = intro
            .contact_card
            .as_ref()
            .unwrap()
            .card
            .identity_wrap_pubkey
            .clone();
        assert!(!expected.is_empty());
        let member_id =
            crate::vault::members::member_id_for_device(&owner_path, intro.device_id).unwrap();
        let row = crate::vault::members::member_file_by_id(&owner_path, member_id).unwrap();
        assert_eq!(row.identity_wrap_pubkey.as_deref(), Some(expected.as_str()));
    }

    #[test]
    fn invite_template_applies_grants_at_approval() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let sgk = handle.unlocked().sgk().expect("sgk in test").clone();
        let work = crate::vault::collections::create_collection(&owner_path, &sgk, "Work").unwrap();
        let template = handle
            .peers_mut()
            .template_create(
                "Contractor",
                crate::vault::members::MemberRole::Viewer,
                vec![crate::vault::templates::TemplateGrant {
                    collection_id: work.id,
                    access: crate::vault::collections::CollectionAccess::Read,
                    expires_in_days: Some(30),
                }],
            )
            .unwrap();
        // Role divergence refuses (fail closed): the admin picked a
        // Viewer template, an Editor role must not ride it.
        assert!(
            handle
                .peers_mut()
                .invite_create_with_template(
                    crate::vault::members::MemberRole::Editor,
                    None,
                    template.id
                )
                .is_err()
        );
        let code = handle
            .peers_mut()
            .invite_create_with_template(
                crate::vault::members::MemberRole::Viewer,
                None,
                template.id,
            )
            .unwrap();
        // Deleting the template now must NOT change the pending invite:
        // the invite is the contract.
        handle.peers_mut().template_delete(template.id).unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let member_id =
            crate::vault::members::member_id_for_device(&owner_path, intro.device_id).unwrap();
        let row = crate::vault::members::member_file_by_id(&owner_path, member_id).unwrap();
        assert_eq!(row.role, crate::vault::members::MemberRole::Viewer);
        // The grant landed from the embedded copy with a ~30-day window.
        let now = crate::vault::templates::now_secs();
        let grants = handle
            .spaces()
            .collections_list()
            .unwrap()
            .into_iter()
            .find(|(id, _, _)| *id == work.id)
            .map(|(_, _, grants)| grants)
            .unwrap();
        let grant = grants
            .iter()
            .find(|g| g.target.member_id() == Some(member_id))
            .unwrap();
        assert_eq!(
            grant.access,
            crate::vault::collections::CollectionAccess::Read
        );
        let expires_at = grant.expires_at.expect("window");
        assert!(expires_at > now + 29 * 86_400);
        assert!(expires_at < now + 31 * 86_400);
        // The per-member key wrap minted at approval (P1 groundwork).
        assert!(
            crate::vault::collections::grant_wrap_path(&owner_path, &work.id, &member_id).exists()
        );
    }

    #[test]
    fn templates_survive_root_key_rotation() {
        let (dir, password) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&password).unwrap();
        let t = h
            .peers_mut()
            .template_create("Auditor", crate::vault::members::MemberRole::Viewer, vec![])
            .unwrap();
        h.keys_mut().rotate_root_key().unwrap();
        let listed = h.peers().templates_list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, t.id);
        assert_eq!(listed[0].name, "Auditor");
        // Still usable after rotation (the store re-sealed under the
        // new key).
        h.peers_mut().template_delete(t.id).unwrap();
        assert!(h.peers().templates_list().unwrap().is_empty());
    }

    #[test]
    fn signing_key_meta_carries_expiry_for_the_badge() {
        let (dir, password) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&password).unwrap();
        let id = h
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Release Key".into();
                ci.kind = crate::types::CipherKind::SigningKey(crate::types::SigningKeyData {
                    private_key: None,
                    passphrase: None,
                    public_key: None,
                    certificates: Vec::new(),
                    key_format: crate::types::KeyFormat::Pem,
                    expires_at: Some(1900000000),
                    issuer: None,
                    subject: None,
                    fingerprint: None,
                });
                ci
            })
            .unwrap();
        let metas = h.ciphers().list_cipher_meta().unwrap();
        let meta = metas.iter().find(|m| m.id == id).unwrap();
        assert_eq!(meta.cipher_type, crate::types::CipherType::SigningKey);
        assert_eq!(meta.expires_at, Some(1900000000));
        assert_eq!(meta.username, None);
    }

    #[test]
    fn signing_key_save_recomputes_metadata_from_the_certificate() {
        let (dir, password) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&password).unwrap();
        let pem = crate::crypto::cert::fixture::pem_certificate(
            "260101000000Z",
            "300101000000Z",
            "leaf.example",
        );
        let second = crate::crypto::cert::fixture::pem_certificate(
            "260101000000Z",
            "270101000000Z", // earlier expiry wins the badge
            "intermediate",
        );
        let id = h
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Release Key".into();
                ci.kind = crate::types::CipherKind::SigningKey(crate::types::SigningKeyData {
                    private_key: None,
                    passphrase: None,
                    public_key: None,
                    certificates: vec![pem, second],
                    key_format: crate::types::KeyFormat::Pem,
                    expires_at: Some(9_999_999_999),
                    issuer: None,
                    subject: Some("user typed this".into()),
                    fingerprint: None,
                });
                ci
            })
            .unwrap();
        let CipherRead::Decrypted(c) = h.ciphers().get_cipher(id).unwrap() else {
            panic!("expected decrypted");
        };
        let crate::types::CipherKind::SigningKey(data) = &c.kind else {
            panic!("expected SigningKey");
        };
        assert_eq!(data.subject.as_deref(), Some("CN=leaf.example"));
        assert_eq!(data.issuer.as_deref(), Some("CN=Test CA"));
        // The badge uses the earliest expiry across the chain, not the
        // leaf's and not the caller-supplied placeholder.
        assert_eq!(data.expires_at, Some(1_798_761_600)); // 2027-01-01
        assert_eq!(data.fingerprint.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn signing_key_with_an_unreadable_leaf_keeps_user_metadata() {
        let (dir, password) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&password).unwrap();
        // Leaf unreadable, intermediate fine. Deriving the subject from the
        // intermediate would mislabel the entry, so the user-typed fields
        // stand untouched.
        let id = h
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Broken Chain".into();
                ci.kind = crate::types::CipherKind::SigningKey(crate::types::SigningKeyData {
                    private_key: None,
                    passphrase: None,
                    public_key: None,
                    certificates: vec![
                        "garbage-not-a-pem".into(),
                        crate::crypto::cert::fixture::pem_certificate(
                            "260101000000Z",
                            "300101000000Z",
                            "intermediate",
                        ),
                    ],
                    key_format: crate::types::KeyFormat::Pem,
                    expires_at: Some(9_999_999_999),
                    issuer: None,
                    subject: Some("user typed this".into()),
                    fingerprint: None,
                });
                ci
            })
            .unwrap();
        let CipherRead::Decrypted(c) = h.ciphers().get_cipher(id).unwrap() else {
            panic!("expected decrypted");
        };
        let crate::types::CipherKind::SigningKey(data) = &c.kind else {
            panic!("expected SigningKey");
        };
        assert_eq!(data.subject.as_deref(), Some("user typed this"));
        assert_eq!(data.expires_at, Some(9_999_999_999));
    }

    #[test]
    fn identity_rotation_rewraps_own_grant_wraps() {
        let (dir, password) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&password).unwrap();
        let member_id =
            crate::vault::members::member_id_for_device(dir.path(), h.device_id).unwrap();
        let card = h.peers().contact_card_signed().unwrap();
        let mut row = crate::vault::members::member_file_by_id(dir.path(), member_id).unwrap();
        row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(dir.path(), &row).unwrap();
        let sgk = h.unlocked().sgk().expect("sgk in test").clone();
        let file =
            crate::vault::collections::create_collection(dir.path(), &sgk, "Shared").unwrap();
        crate::vault::collections::upsert_grant(
            dir.path(),
            &sgk,
            &file.id,
            crate::vault::collections::CollectionGrant {
                target: crate::vault::collections::GrantTarget::Member { id: member_id },
                access: crate::vault::collections::CollectionAccess::Write,
                expires_at: None,
            },
        )
        .unwrap();
        let old_keys = crate::vault::identity::IdentityKeys::from_seed(
            &h.unlocked().identity.as_ref().unwrap().seed(),
        );
        h.keys_mut().rotate_identity().unwrap();
        // The row carries the NEW wrap pubkey; the new identity opens
        // the re-wrapped CK, the old one is dead.
        let row2 = crate::vault::members::member_file_by_id(dir.path(), member_id).unwrap();
        assert_ne!(
            row2.identity_wrap_pubkey.as_deref(),
            Some(card.card.identity_wrap_pubkey.as_str())
        );
        let new_keys = h.unlocked().identity.as_ref().unwrap();
        let new_hybrid = new_keys.hybrid_wrapping_secret_bytes();
        crate::vault::collections::open_grant_wrap_with_hybrid(
            dir.path(),
            &file.id,
            &member_id,
            new_keys.wrapping_secret(),
            Some(&new_hybrid[..]),
        )
        .unwrap();
        let old_hybrid = old_keys.hybrid_wrapping_secret_bytes();
        assert!(
            crate::vault::collections::open_grant_wrap_with_hybrid(
                dir.path(),
                &file.id,
                &member_id,
                old_keys.wrapping_secret(),
                Some(&old_hybrid[..]),
            )
            .is_err()
        );
    }

    #[cfg(feature = "git-sync")]
    #[test]
    fn timeline_derives_structural_history_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let password = "test-timeline-password";
        let (handle, _secrets) = creation::VaultCreator::new(dir.path(), password, "test-device")
            .kdf_profile(KdfProfile::MobileLow)
            .execute()
            .unwrap();
        drop(handle);

        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(password).unwrap();
        let seal = h.devkey_seal();
        let device = h.device_id.to_string();

        // A live member row to grant to (12-field literal, house test
        // convention).
        let member_id = uuid::Uuid::new_v4();
        let row = crate::vault::members::MemberFile {
            id: member_id,
            display_name: "Ada".into(),
            email: None,
            role: crate::vault::members::MemberRole::Editor,
            trust: crate::vault::members::TrustLevel::Channel,
            identity_signing_pubkey: Some(hex::encode([1u8; 32])),
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        crate::vault::members::write_member(dir.path(), &row).unwrap();

        let engine = crate::sync::engine::SyncEngine::new(dir.path(), &device, seal.as_deref());
        let repo = engine.open_repo().unwrap();
        engine.commit_all(&repo, "member row").unwrap();

        let cid = h.spaces_mut().collection_create("Work").unwrap();
        h.lock();
        drop(h);
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(password).unwrap();
        engine.commit_all(&repo, "collection").unwrap();

        h.spaces_mut()
            .collection_grant(
                cid,
                crate::vault::collections::GrantTarget::Member { id: member_id },
                crate::vault::collections::CollectionAccess::Write,
                None,
            )
            .unwrap();
        drop(h);
        engine.commit_all(&repo, "grant").unwrap();

        let feed = crate::sync::engine::SyncEngine::derive_timeline(&repo, 100).unwrap();
        let kinds: Vec<&str> = feed.iter().map(|e| e.kind.as_str()).collect();
        // Newest-first: the grant is the most recent fact, the vault's
        // birth the oldest.
        assert_eq!(kinds.first().copied(), Some("grant-added"));
        assert!(kinds.contains(&"collection-created"), "kinds: {kinds:?}");
        assert!(kinds.contains(&"member-added"), "kinds: {kinds:?}");
        assert_eq!(kinds.last().copied(), Some("vault-created"));
        // Positional order: grant before collection before birth.
        let grant_at = kinds.iter().position(|k| *k == "grant-added").unwrap();
        let coll_at = kinds
            .iter()
            .position(|k| *k == "collection-created")
            .unwrap();
        let born_at = kinds.iter().position(|k| *k == "vault-created").unwrap();
        assert!(grant_at < coll_at && coll_at < born_at);
        // Genesis attribution falls back to the creator label; the
        // grant commit's actor resolves to the creator's display name
        // (the only member row at that point).
        assert_eq!(feed.last().unwrap().actor, "the space's creator");
        assert!(!feed[0].actor.is_empty());
        assert_eq!(
            feed[0].detail,
            format!("member {}: write", &member_id.to_string()[..8])
        );
    }

    fn create_test_vault() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let password = "test-password-unlock-flow";

        let (handle, _secrets) = creation::VaultCreator::new(dir.path(), password, "test-device")
            .kdf_profile(KdfProfile::MobileLow)
            .initialize_git(false)
            .execute()
            .unwrap();
        drop(handle); // Release locks so tests can re-open

        (dir, password.to_string())
    }

    #[test]
    fn mismatched_keystore_reports_unpaired_not_wrong_password() {
        // A keystore that opens but does not match the vault's keywrap is a
        // stale/reinstalled device: the error must say so instead of
        // collapsing into the generic wrong-password surface.
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        handle.lock();

        // Overwrite the keystore with a foreign legacy-plaintext key: the
        // file loader accepts it, the keywrap HPKE open cannot.

        let mut x = [0u8; 32];
        let mut e = [0u8; 32];
        getrandom::fill(&mut x).expect("os entropy");
        getrandom::fill(&mut e).expect("os entropy");
        let foreign = serde_json::json!({
            "x25519_private": hex::encode(x),
            "ed25519_private": hex::encode(e),
        });
        std::fs::write(
            dir.path().join("meta/device-privkey.json"),
            foreign.to_string(),
        )
        .unwrap();

        let mut handle = VaultHandle::open(dir.path()).unwrap();
        let err = handle.unlock(&password).unwrap_err();
        assert!(
            err.to_string().contains("no longer paired"),
            "expected the unpaired-device error, got: {err}"
        );
    }

    #[test]
    fn open_and_unlock_roundtrip() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        assert!(!handle.is_unlocked());

        handle.unlock(&password).unwrap();
        assert!(handle.is_unlocked());

        handle.lock();
        assert!(!handle.is_unlocked());
    }

    #[test]
    fn wrong_password_fails() {
        let (dir, _password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        assert!(handle.unlock("wrong-password").is_err());
    }

    /// S2 IS-5 review fix: settings-pub.json writers merge instead of
    /// rebuild, so the pair-space shape flag survives a settings save
    /// or a locale change.
    #[test]
    fn settings_writers_preserve_space_flag() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        crate::vault::space::set_space_flag(dir.path(), true).unwrap();

        handle
            .save_settings(&crate::vault::manifest::VaultSettings::default())
            .unwrap();
        handle.save_locale("es").unwrap();

        let pub_json: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/settings-pub.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(pub_json["space"], serde_json::json!(true));
        assert_eq!(pub_json["lang"], serde_json::json!("es"));
    }

    /// S2 IS-3: one-shot item package end-to-end. B shares their card
    /// with A, A wraps an item to it, B imports the package as a fresh
    /// entry (new id, B's keys, sender name from the verified card).
    #[test]
    fn item_package_two_vault_roundtrip() {
        let (dir_a, pw_a) = create_test_vault();
        let (dir_b, pw_b) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        let mut b = VaultHandle::open(dir_b.path()).unwrap();
        b.unlock(&pw_b).unwrap();

        let kind: crate::types::CipherKind = serde_json::from_str(
            r#"{"type":"login","data":{"username":"u","password":"p","fido2_credentials":[{"credential_id":"abc","key_type":"public-key","key_algorithm":"ES256","key_curve":"P-256","key_value":"aa","rp_id":"bank.example","counter":0,"aaguid":"00000000-0000-0000-0000-000000000000","creation_date":1700000000,"private_key_missing":true}]}}"#,
        )
        .unwrap();
        let foreign_folder = Uuid::new_v4();
        let source_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.folder_id = Some(foreign_folder);
                ci.collection_id = None;
                ci.kind = kind;
                ci.archived = true;
                ci.created_at = Some(1_600_000_000);
                ci
            })
            .unwrap();

        // B's card lands in A's address book at Channel — the only
        // trust level a package needs (inert copy).
        let card_code = b.peers().contact_card_create().unwrap();
        a.peers_mut().contacts_import_card(&card_code).unwrap();
        let contact_card = a.peers().contacts_list().unwrap()[0].card.clone();

        let bytes = a
            .peers()
            .export_item_package(source_id, &contact_card)
            .unwrap();
        let (new_id, sender) = b.peers_mut().import_item_package(&bytes).unwrap();
        assert_ne!(new_id, source_id, "import must be a fresh copy");
        assert_eq!(
            sender,
            a.peers().contacts_list().unwrap()[0].card.display_name
        );

        match b.ciphers().get_cipher(new_id).unwrap() {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "Bank");
                assert!(matches!(c.kind, crate::types::CipherKind::Login(_)));
                assert!(c.password_history.is_empty(), "history never travels");
                assert!(c.attachments.is_empty(), "attachments never travel");
                assert_eq!(c.folder_id, None, "foreign folder_id must be stripped");
                assert!(!c.archived, "archived flag must not travel");
                assert_ne!(
                    c.created_at, 1_600_000_000,
                    "creation timestamp must be reset"
                );
                // Sharing-posture symmetry with the outbox: passkeys are
                // live credentials and never travel in a one-shot package.
                if let crate::types::CipherKind::Login(login) = &c.kind {
                    assert!(login.fido2_credentials.is_none(), "passkeys never travel");
                }
            }
            CipherRead::Locked(_) => panic!("imported cipher must be readable"),
        }
    }

    /// S2 IS-3: a contact whose card predates the wrap pubkey (empty
    /// field, e.g. an address-book row stored before card v2) refuses
    /// export with the re-share guidance instead of failing cryptically.
    #[test]
    fn item_package_refuses_card_without_wrap_key() {
        let (dir_a, pw_a) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();

        let kind: crate::types::CipherKind =
            serde_json::from_str(r#"{"type":"login","data":{"username":"u","password":"p"}}"#)
                .unwrap();
        let source_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.kind = kind;
                ci
            })
            .unwrap();

        let legacy = crate::vault::contacts::ContactCard {
            display_name: "Old Card".into(),
            email: None,
            identity_signing_pubkey: hex::encode([1u8; 32]),
            identity_wrap_pubkey: String::new(),
            identity_hybrid_wrap_pubkey: None,
            created_at: 1,
        };
        let err = a
            .peers()
            .export_item_package(source_id, &legacy)
            .unwrap_err()
            .to_string();
        assert!(err.contains("share their card again"), "err: {err}");
    }

    /// S2 IS-4b: outbox live mirror end-to-end. A publishes an entry to
    /// an outbox folder addressed to B's card; B links and reads
    /// (view-only, nothing imported); A edits the cipher, resync
    /// re-publishes (digest changed → commit), B sees the new value; A
    /// deletes the source, resync unpublishes, B sees an empty list.
    #[test]
    fn outbox_live_mirror_two_vaults() {
        let (dir_a, pw_a) = create_test_vault();
        let (dir_b, pw_b) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        let mut b = VaultHandle::open(dir_b.path()).unwrap();
        b.unlock(&pw_b).unwrap();

        let passkey = crate::types::PasskeyData {
            credential_id: "abc".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "aa".into(),
            rp_id: "bank.example".into(),
            rp_name: Some("Bank".into()),
            user_handle: None,
            user_name: Some("u".into()),
            user_display_name: None,
            counter: 0,
            aaguid: uuid::Uuid::nil(),
            prf_key: Some(vec![9, 9, 9]),
            private_key: Some(vec![1, 2, 3]),
            private_key_missing: false,
            linked_login_id: None,
            creation_date: 1_700_000_000,
            name: Some("pk".into()),
        };
        let mut login_data = crate::types::LoginData {
            username: Some("u".into()),
            password: Some("p".into()),
            uris: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            favicon: Default::default(),
            fido2_credentials: Default::default(),
        };
        login_data.fido2_credentials = Some(vec![passkey]);
        let kind = crate::types::CipherKind::Login(login_data);
        let source_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.kind = kind;
                ci
            })
            .unwrap();

        let card_code = b.peers().contact_card_create().unwrap();
        a.peers_mut().contacts_import_card(&card_code).unwrap();
        let contact_card = a.peers().contacts_list().unwrap()[0].card.clone();

        let ob_dir = tempfile::TempDir::new().unwrap();
        let outbox_dir = ob_dir.path().join("outbox-mirror");
        let report = a
            .peers_mut()
            .outbox_publish(&outbox_dir, source_id, &contact_card)
            .unwrap();
        assert!(report.committed);

        // B links with their OWN identity (the keywrap is addressed to
        // them) and reads.
        let link = b.peers_mut().outbox_link(&outbox_dir).unwrap();
        let entries = b.peers().outbox_list_entries(link.outbox_id).unwrap();
        assert_eq!(entries.len(), 1);
        // View-only mirror: no passkey material travels.
        let mirrored = serde_json::to_string(&entries[0].item).unwrap();
        assert!(!mirrored.contains("fido2"), "passkeys must not mirror");
        assert_eq!(
            entries[0].sender_name,
            a.peers().contacts_list().unwrap()[0].card.display_name
        );

        // Edit → resync → the mirror serves the new value.
        let kind2: crate::types::CipherKind = serde_json::from_str(
            r#"{"type":"login","data":{"username":"u","password":"new-pass"}}"#,
        )
        .unwrap();
        a.ciphers_mut()
            .update_cipher(source_id, &{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.kind = kind2;
                ci
            })
            .unwrap();
        let resync = a.peers_mut().outbox_resync_all().unwrap();
        assert!(
            resync
                .iter()
                .any(|(id, committed)| *id == source_id && *committed)
        );
        let entries = b.peers().outbox_list_entries(link.outbox_id).unwrap();
        let crate::types::CipherKind::Login(login) = &entries[0].item.kind else {
            panic!("expected login");
        };
        assert_eq!(login.password.as_deref(), Some("new-pass"));

        // Source deleted → unpublish on the next resync.
        a.ciphers().delete_cipher(source_id).unwrap();
        a.peers_mut().outbox_resync_all().unwrap();
        let entries = b.peers().outbox_list_entries(link.outbox_id).unwrap();
        assert!(entries.is_empty(), "deleted source must unpublish");
    }

    /// S2 IS-4b review: a PURGED (hard-deleted) source errors in
    /// get_cipher; the resync must unpublish it, not abort (a purge
    /// would otherwise wedge every later resync on the outbox).
    /// S3-1: collection lifecycle end-to-end on the handle, plus rotation
    /// coverage (content keys re-wrapped under the new SGK epoch).
    #[test]
    fn assign_refuses_when_source_envelope_is_unreadable() {
        let (dir, pw) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&pw).unwrap();

        let mk_input = |name: &str, pw: &str| {
            let kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("u".into()),
                password: Some(pw.into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            {
                let mut ci = crate::types::CipherInput::default();
                ci.name = name.into();
                ci.kind = kind;
                ci
            }
        };
        let id = h
            .ciphers_mut()
            .add_cipher(&mk_input("Corrupt Source", "p"))
            .unwrap();
        let flat = dir.path().join(format!("ciphers/{id}.enc"));
        let good = std::fs::read(&flat).unwrap();
        let col = h.spaces_mut().collection_create("W").unwrap();
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        let dirs = crate::vault::collections::load_dir_map(dir.path());
        let scoped = dir.path().join(format!("ciphers/{}/{}.enc", dirs[0].0, id));
        // Crash residue: the source copy is corrupt, the target copy is
        // the only good one.
        std::fs::write(&flat, b"garbage-not-an-envelope").unwrap();
        // Resolution skips the corrupt copy and reads the good one.
        assert!(matches!(
            h.ciphers().get_cipher(id),
            Ok(CipherRead::Decrypted(_))
        ));
        // A same-collection assign converges nothing here: the corrupt
        // residue may be a newer envelope version, so it stays on disk
        // (resolution already skips it) and the good copy is untouched.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        assert!(flat.exists());
        assert!(scoped.exists());
        assert!(matches!(
            h.ciphers().get_cipher(id),
            Ok(CipherRead::Decrypted(_))
        ));
        // Every copy unreadable: the move refuses rather than guessing.
        std::fs::write(&scoped, b"garbage-two").unwrap();
        std::fs::write(&flat, b"garbage-three").unwrap();
        assert!(
            h.ciphers_mut()
                .assign_cipher_to_collection(id, Some(col))
                .is_err()
        );
        let _ = good;
    }

    #[test]
    fn unassign_converges_a_stale_scoped_copy() {
        let (dir, pw) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&pw).unwrap();

        let mk_input = |name: &str, pw: &str| {
            let kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("u".into()),
                password: Some(pw.into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            {
                let mut ci = crate::types::CipherInput::default();
                ci.name = name.into();
                ci.kind = kind;
                ci
            }
        };
        let id = h
            .ciphers_mut()
            .add_cipher(&mk_input("Unassign Crash", "p"))
            .unwrap();
        let flat = dir.path().join(format!("ciphers/{id}.enc"));
        let col = h.spaces_mut().collection_create("W").unwrap();
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        let dirs = crate::vault::collections::load_dir_map(dir.path());
        let scoped = dir.path().join(format!("ciphers/{}/{}.enc", dirs[0].0, id));
        let scoped_bytes = std::fs::read(&scoped).unwrap();
        // Crash mid-unassign: the fresh flat copy exists, the stale
        // scoped copy was never removed.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, None)
            .unwrap();
        std::fs::write(&scoped, &scoped_bytes).unwrap();
        // A retry converges: the stale scoped copy is dropped.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, None)
            .unwrap();
        assert!(!scoped.exists());
        assert!(flat.exists());
        assert!(matches!(
            h.ciphers().get_cipher(id),
            Ok(CipherRead::Decrypted(_))
        ));
    }

    #[test]
    fn dual_domain_presence_resolves_by_update_seq() {
        let (dir, pw) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&pw).unwrap();

        let mk_input = |name: &str, pw: &str| {
            let kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("u".into()),
                password: Some(pw.into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            {
                let mut ci = crate::types::CipherInput::default();
                ci.name = name.into();
                ci.kind = kind;
                ci
            }
        };
        let id = h
            .ciphers_mut()
            .add_cipher(&mk_input("Crash Window", "p"))
            .unwrap();

        let flat = dir.path().join(format!("ciphers/{id}.enc"));
        let stale = std::fs::read(&flat).unwrap();
        let col = h.spaces_mut().collection_create("W").unwrap();
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        let dirs = crate::vault::collections::load_dir_map(dir.path());
        let scoped = dir.path().join(format!("ciphers/{}/{}.enc", dirs[0].0, id));
        // Crash simulation: the stale flat envelope is back on disk
        // alongside the fresh collection copy.
        std::fs::write(&flat, &stale).unwrap();
        // Resolution must prefer the fresher collection copy, not the
        // flat path by file layout.
        assert_eq!(h.ciphers().cipher_file_path(id).unwrap(), scoped);
        // Assigning to the same collection again converges: the stale
        // flat copy is removed.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        assert!(!flat.exists());
        assert!(scoped.exists());
        assert!(matches!(
            h.ciphers().get_cipher(id),
            Ok(CipherRead::Decrypted(_))
        ));
    }

    #[test]
    fn cipher_collection_assignment_moves_files() {
        let (dir, pw) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&pw).unwrap();

        let mk_input = |name: &str, pw: &str| {
            let kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("u".into()),
                password: Some(pw.into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            {
                let mut ci = crate::types::CipherInput::default();
                ci.name = name.into();
                ci.kind = kind;
                ci
            }
        };
        let id = h
            .ciphers_mut()
            .add_cipher(&mk_input("In Collection", "p"))
            .unwrap();

        let col = h.spaces_mut().collection_create("Work").unwrap();
        let flat = dir.path().join(format!("ciphers/{id}.enc"));
        assert!(flat.exists());
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        assert!(!flat.exists());
        // The file now lives in the collection's scoped directory.
        let dirs = crate::vault::collections::load_dir_map(dir.path());
        assert_eq!(dirs.len(), 1);
        let scoped_path = dir.path().join(format!("ciphers/{}/{}.enc", dirs[0].0, id));
        assert!(scoped_path.exists());
        // Reads, updates, and trash flows work through the scoped path.
        assert!(matches!(
            h.ciphers().get_cipher(id),
            Ok(CipherRead::Decrypted(_))
        ));
        let upd = mk_input("In Collection", "new-pass");
        h.ciphers_mut().update_cipher(id, &upd).unwrap();
        // Unassign moves it back to the personal flat path.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, None)
            .unwrap();
        assert!(flat.exists());
        assert!(!scoped_path.exists());
        // Assign to a missing collection fails closed.
        let ghost = Uuid::new_v4();
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(ghost))
            .unwrap_err();
        // Delete from the collection dir lands in trash PRESERVING the
        // collection subdir (S3-7c: same-domain restore); restore returns
        // it to the collection dir it came from.
        h.ciphers_mut()
            .assign_cipher_to_collection(id, Some(col))
            .unwrap();
        h.ciphers().delete_cipher(id).unwrap();
        let dir_name = scoped_path
            .parent()
            .and_then(|p| p.file_name())
            .unwrap()
            .to_string_lossy()
            .to_string();
        let mut trash_scoped = dir.path().join("trash");
        trash_scoped.push(dir_name);
        trash_scoped.push(format!("{id}.enc"));
        assert!(trash_scoped.exists());
        h.ciphers().restore_cipher(id).unwrap();
        assert!(scoped_path.exists());
        assert!(!flat.exists());
    }

    #[test]
    fn cipher_assignment_requires_collection_write_grant() {
        // F1 review fix: a non-grantee session device must not be able
        // to mint a commit that peers would refuse (wedging the vault).
        let (dir, pw) = create_test_vault();
        let mut h = VaultHandle::open(dir.path()).unwrap();
        h.unlock(&pw).unwrap();
        let col = h.spaces_mut().collection_create("Shared").unwrap();

        // Rebind the session device to a fresh Editor member row.
        let editor = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: editor,
                display_name: "Editor".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        // Strip the genesis owner binding first: a device bound in two
        // subtrees now fails closed (2026-10-01 review blocker), so the
        // planted Editor binding must be the only one.
        for entry in std::fs::read_dir(dir.path().join("meta/members"))
            .unwrap()
            .flatten()
        {
            let stale = entry
                .path()
                .join("devices")
                .join(format!("{}.json", h.device_id));
            if stale.exists() {
                std::fs::remove_file(stale).unwrap();
            }
        }
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id: h.device_id,
                member_id: editor,
                extra: Default::default(),
            },
        )
        .unwrap();

        let kind = crate::types::CipherKind::Login(crate::types::LoginData {
            username: Some("u".into()),
            password: Some("p".into()),
            uris: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            favicon: Default::default(),
            fido2_credentials: Default::default(),
        });
        let cid = h
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "E".into();
                ci.kind = kind;
                ci
            })
            .unwrap();
        // No grant: refused before any commit can be created.
        h.ciphers_mut()
            .assign_cipher_to_collection(cid, Some(col))
            .unwrap_err();
        // Grant write on the collection, directly on disk (the editor
        // session cannot call collection_grant).
        let sgk = h.unlocked().sgk().expect("sgk in test").clone();
        crate::vault::collections::upsert_grant(
            dir.path(),
            &sgk,
            &col,
            crate::vault::collections::CollectionGrant {
                target: crate::vault::collections::GrantTarget::Member { id: editor },
                access: crate::vault::collections::CollectionAccess::Write,
                expires_at: None,
            },
        )
        .unwrap();
        h.ciphers_mut()
            .assign_cipher_to_collection(cid, Some(col))
            .unwrap();
        // Moving out also needs the write grant; revoke it first.
        crate::vault::collections::revoke_grant(
            dir.path(),
            &sgk,
            &col,
            &crate::vault::collections::GrantTarget::Member { id: editor },
        )
        .unwrap();
        h.ciphers_mut()
            .assign_cipher_to_collection(cid, None)
            .unwrap_err();
    }

    #[test]
    fn collections_lifecycle_rotation() {
        let (dir_a, pw_a) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();

        // Owner session: full lifecycle.
        let id = a.spaces_mut().collection_create("Servers").unwrap();
        a.spaces_mut().collection_rename(id, "Infra").unwrap();
        let rows = a.spaces().collections_list().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, "Infra");

        // Grant to a live member; revoke.
        let member = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir_a.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir_a.path(),
            &crate::vault::members::MemberFile {
                id: member,
                display_name: "Alicia".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        a.spaces_mut()
            .collection_grant(
                id,
                crate::vault::collections::GrantTarget::Member { id: member },
                crate::vault::collections::CollectionAccess::Write,
                None,
            )
            .unwrap();
        assert_eq!(a.spaces().collections_list().unwrap()[0].2.len(), 1);
        a.spaces_mut()
            .collection_revoke(
                id,
                crate::vault::collections::GrantTarget::Member { id: member },
            )
            .unwrap();
        assert_eq!(a.spaces().collections_list().unwrap()[0].2.len(), 0);

        // Rotation: the content keys must re-wrap under the new SGK.
        a.keys_mut().rotate_root_key().unwrap();
        let names: Vec<String> = a
            .spaces()
            .collections_list()
            .unwrap()
            .into_iter()
            .map(|(_, n, _)| n)
            .collect();
        assert_eq!(names, vec!["Infra".to_string()]);

        a.spaces_mut().collection_delete(id).unwrap();
        assert!(a.spaces().collections_list().unwrap().is_empty());
    }

    /// S3-1: the admin gate refuses a session device bound to an Editor row
    /// (plan §10.2: editors do not create collections).
    #[test]
    fn collections_create_refused_for_editor_device() {
        let (dir_a, pw_a) = create_test_vault();
        let device_id = {
            let h = VaultHandle::open(dir_a.path()).unwrap();
            h.device_id
        };
        let member = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir_a.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir_a.path(),
            &crate::vault::members::MemberFile {
                id: member,
                display_name: "Editor Person".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        crate::vault::members::write_device_binding(
            dir_a.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: member,
                extra: Default::default(),
            },
        )
        .unwrap();
        // Synthetic test strips founder's owner role leaving no live admin; drop min-client-version signature check.
        let _ = std::fs::remove_file(
            dir_a
                .path()
                .join(crate::vault::min_version::MIN_CLIENT_VERSION_FILE),
        );
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        assert!(a.spaces_mut().collection_create("Nope").is_err());
        assert!(a.spaces().collections_list().is_ok());
        // The gate is per-op: rename/delete/grant/revoke all refuse for a
        // non-admin session device.
        let fake = uuid::Uuid::new_v4();
        assert!(a.spaces_mut().collection_rename(fake, "X").is_err());
        assert!(a.spaces_mut().collection_delete(fake).is_err());
        assert!(
            a.spaces_mut()
                .collection_grant(
                    fake,
                    crate::vault::collections::GrantTarget::Member { id: member },
                    crate::vault::collections::CollectionAccess::Read,
                    None
                )
                .is_err()
        );
        assert!(
            a.spaces_mut()
                .collection_revoke(
                    fake,
                    crate::vault::collections::GrantTarget::Member { id: member }
                )
                .is_err()
        );
    }
    #[test]
    fn delegated_manager_gates_follow_manage_grant() {
        let (dir_a, pw_a) = create_test_vault();
        let device_id = {
            let h = VaultHandle::open(dir_a.path()).unwrap();
            h.device_id
        };
        let mut owner = VaultHandle::open(dir_a.path()).unwrap();
        owner.unlock(&pw_a).unwrap();
        // The owner mints two collections and a manage grant for a new
        // Editor member BEFORE the session device rebinds to it.
        let c1 = owner.spaces_mut().collection_create("Servers").unwrap();
        let c2 = owner.spaces_mut().collection_create("Finance").unwrap();
        let member = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir_a.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir_a.path(),
            &crate::vault::members::MemberFile {
                id: member,
                display_name: "Manager Person".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        owner
            .spaces_mut()
            .collection_grant(
                c1,
                crate::vault::collections::GrantTarget::Member { id: member },
                crate::vault::collections::CollectionAccess::Manage,
                None,
            )
            .unwrap();
        // Rebind the session device to the Editor/manager member. Strip
        // the genesis binding first: duplicate device bindings fail closed
        // now (2026-10-01 review blocker).
        for entry in std::fs::read_dir(dir_a.path().join("meta/members"))
            .unwrap()
            .flatten()
        {
            let stale = entry
                .path()
                .join("devices")
                .join(format!("{device_id}.json"));
            if stale.exists() {
                std::fs::remove_file(stale).unwrap();
            }
        }
        crate::vault::members::write_device_binding(
            dir_a.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: member,
                extra: Default::default(),
            },
        )
        .unwrap();
        // Synthetic test strips founder's owner role leaving no live admin; drop min-client-version signature check.
        let _ = std::fs::remove_file(
            dir_a
                .path()
                .join(crate::vault::min_version::MIN_CLIENT_VERSION_FILE),
        );
        let mut m = VaultHandle::open(dir_a.path()).unwrap();
        m.unlock(&pw_a).unwrap();
        let stranger = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir_a.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir_a.path(),
            &crate::vault::members::MemberFile {
                id: stranger,
                display_name: "Stranger Person".into(),
                email: None,
                role: crate::vault::members::MemberRole::Viewer,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        // Manager powers on the managed collection: grant, rename,
        // revoke.
        m.spaces_mut()
            .collection_grant(
                c1,
                crate::vault::collections::GrantTarget::Member { id: stranger },
                crate::vault::collections::CollectionAccess::Read,
                None,
            )
            .unwrap();
        m.spaces_mut()
            .collection_rename(c1, "Servers Renamed")
            .unwrap();
        m.spaces_mut()
            .collection_revoke(
                c1,
                crate::vault::collections::GrantTarget::Member { id: stranger },
            )
            .unwrap();
        // Outside the managed scope everything refuses: grants on the
        // other collection, and create/delete stay admin-only.
        assert!(
            m.spaces_mut()
                .collection_grant(
                    c2,
                    crate::vault::collections::GrantTarget::Member { id: stranger },
                    crate::vault::collections::CollectionAccess::Read,
                    None
                )
                .is_err()
        );
        assert!(
            m.spaces_mut()
                .collection_revoke(
                    c2,
                    crate::vault::collections::GrantTarget::Member { id: stranger }
                )
                .is_err()
        );
        assert!(m.spaces_mut().collection_rename(c2, "Nope").is_err());
        assert!(m.spaces_mut().collection_create("Nope").is_err());
        assert!(m.spaces_mut().collection_delete(c1).is_err());
        assert!(m.spaces_mut().collection_delete(c2).is_err());
    }
    #[test]
    fn outbox_resync_survives_purged_source() {
        let (dir_a, pw_a) = create_test_vault();
        let (dir_b, pw_b) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        let mut b = VaultHandle::open(dir_b.path()).unwrap();
        b.unlock(&pw_b).unwrap();

        let kind: crate::types::CipherKind =
            serde_json::from_str(r#"{"type":"login","data":{"username":"u","password":"p"}}"#)
                .unwrap();
        let source_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.kind = kind;
                ci
            })
            .unwrap();
        let card_code = b.peers().contact_card_create().unwrap();
        a.peers_mut().contacts_import_card(&card_code).unwrap();
        let contact_card = a.peers().contacts_list().unwrap()[0].card.clone();
        let ob_dir = tempfile::TempDir::new().unwrap();
        let outbox_dir = ob_dir.path().join("outbox-purge");
        a.peers_mut()
            .outbox_publish(&outbox_dir, source_id, &contact_card)
            .unwrap();

        a.ciphers().delete_cipher(source_id).unwrap();
        a.ciphers().purge_old_trash(0).unwrap();
        // Purged: get_cipher now errors CipherNotFound. Resync must
        // still succeed and unpublish.
        let resync = a.peers_mut().outbox_resync_all().unwrap();
        assert!(resync.iter().any(|(id, _)| *id == source_id));
        let link = b.peers_mut().outbox_link(&outbox_dir).unwrap();
        let entries = b.peers().outbox_list_entries(link.outbox_id).unwrap();
        assert!(entries.is_empty(), "purged source must unpublish");
    }

    /// S2 IS-4b: the outbox registries are RootKey-derived and must
    /// survive a rotation re-encrypted (the P4 coverage rule).
    #[test]
    fn rotation_reencrypts_outbox_registries() {
        let (dir_a, pw_a) = create_test_vault();
        let (dir_b, pw_b) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        let mut b = VaultHandle::open(dir_b.path()).unwrap();
        b.unlock(&pw_b).unwrap();

        let kind: crate::types::CipherKind =
            serde_json::from_str(r#"{"type":"login","data":{"username":"u","password":"p"}}"#)
                .unwrap();
        let source_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Bank".into();
                ci.kind = kind;
                ci
            })
            .unwrap();
        let card_code = b.peers().contact_card_create().unwrap();
        a.peers_mut().contacts_import_card(&card_code).unwrap();
        let contact_card = a.peers().contacts_list().unwrap()[0].card.clone();
        let ob_dir = tempfile::TempDir::new().unwrap();
        let outbox_dir = ob_dir.path().join("outbox-rot");
        a.peers_mut()
            .outbox_publish(&outbox_dir, source_id, &contact_card)
            .unwrap();

        a.keys_mut().rotate_root_key().unwrap();
        let rows = a.peers().outbox_list().unwrap();
        assert_eq!(rows.len(), 1, "registry must survive rotation");
        assert_eq!(rows[0].published.len(), 1);
    }

    /// S2 IS-6: both reveal flavors end-to-end from a real vault cipher.
    /// Contact flavor: B's card, B's identity opens it (TOTP opted in,
    /// code computed, seed never surfaces). Guest flavor: passphrase
    /// opens it (no TOTP unless opted in, no sender). Non-Login ciphers
    /// and past expiries refuse at export.
    #[test]
    fn reveal_flavors_roundtrip_and_guards() {
        let (dir_a, pw_a) = create_test_vault();
        let (dir_b, pw_b) = create_test_vault();
        let mut a = VaultHandle::open(dir_a.path()).unwrap();
        a.unlock(&pw_a).unwrap();
        let mut b = VaultHandle::open(dir_b.path()).unwrap();
        b.unlock(&pw_b).unwrap();

        // Guest sharing is opt-in (2026-10-03): this flavor test exercises
        // the reveal machinery, not the door, so vault a opts in up front.
        // The door itself is covered by space_settings_roundtrip_and_guest_gate.
        let mut settings = a.get_settings().unwrap();
        settings.guest_enabled = Some(true);
        a.save_settings(&settings).unwrap();

        let source_id = a
            .ciphers_mut().add_cipher(&{
    let mut ci = crate::types::CipherInput::default();
    ci.name = "Team login".into();
    ci.kind =
        serde_json::from_str(
        r#"{"type":"login","data":{"username":"ada",
        "password":"hunter2",
        "uris":[{"uri":"https://app.example.com"}],
        "totp_uri":"otpauth://totp/Example:ada@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"}}"#,
        )
        .unwrap();
    ci
})
            .unwrap();

        // B's card lands in A's book at Channel (Level 1 is enough).
        let card_code = b.peers().contact_card_create().unwrap();
        a.peers_mut().contacts_import_card(&card_code).unwrap();
        let contact = a.peers().contacts_list().unwrap()[0].card.clone();

        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 86_400;

        // Contact flavor: TOTP opted in, recipient opens with identity.
        let bytes = a
            .peers()
            .export_contact_reveal(source_id, &contact, expires, true)
            .unwrap();
        let opened = b.peers().open_contact_reveal(&bytes).unwrap();
        assert_eq!(opened.item_name, "Team login");
        assert_eq!(opened.url.as_deref(), Some("https://app.example.com"));
        assert_eq!(opened.username.as_deref(), Some("ada"));
        assert_eq!(opened.password.as_deref(), Some("hunter2"));
        let code = opened
            .totp_code
            .clone()
            .expect("totp code computed at open");
        assert_eq!(code.len(), 6, "6-digit TOTP code, got {code}");
        assert!(opened.totp_valid_until.unwrap() > expires - 86_400);
        assert_eq!(
            opened.sender_name.as_deref(),
            Some(contact.display_name.as_str())
        );
        // The seed never surfaces in the opened view.
        let opened_json = serde_json::to_string(&opened).unwrap();
        assert!(
            !opened_json.contains("JBSWY3DPEHPK3PXP"),
            "totp seed must not cross the boundary"
        );

        // Guest flavor: TOTP not opted in, no sender, passphrase opens.
        let (guest_bytes, passphrase) = a
            .peers()
            .export_guest_reveal(source_id, expires, false)
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let guest =
            crate::vault::reveals::open_guest_reveal(&guest_bytes, &passphrase, now).unwrap();
        assert_eq!(guest.password.as_deref(), Some("hunter2"));
        assert_eq!(guest.totp_code, None, "totp is opt-in");
        assert_eq!(guest.sender_name, None);

        // Non-Login ciphers refuse.
        let note_id = a
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Note".into();
                ci.kind = serde_json::from_str(r#"{"type":"secureNote"}"#).unwrap();
                ci
            })
            .unwrap();
        let err = a
            .peers()
            .export_guest_reveal(note_id, expires, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Only logins"), "err: {err}");

        // Past expiry refuses at export.
        let err = a
            .peers()
            .export_guest_reveal(source_id, now - 60, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("future"), "err: {err}");
    }

    /// P4: rotate_root_key must re-encrypt EVERY root-key-derived artifact —
    /// settings, generator history, attachments, and the legacy contact
    /// store joined the pre-existing folders/tags/profile/activity coverage.
    /// After rotation, all of them must be readable at the new epoch, and
    /// the legacy layer blob must unwrap to the NEW root key.
    /// S3-9 (§6.5): Space settings roundtrip through the encrypted store
    /// and the guest_enabled gate on new guest reveals. The flip is a
    /// policy door, not a revocation: a reveal created before the flip
    /// still opens (the file is self-contained, carried by the recipient).
    #[test]
    fn space_settings_roundtrip_and_guest_gate() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Defaults from the §6.5 table.
        let settings = handle.get_settings().unwrap();
        assert_eq!(
            settings.space_invite_authority,
            crate::vault::manifest::InviteAuthority::Admins
        );
        assert!(!settings.allow_viewer_export);
        // 2026-10-03: guests OFF by default — sharing is opt-in now.
        assert_ne!(settings.guest_enabled, Some(true));

        let source_id = handle
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = crate::types::CipherInput::default();
                ci.name = "Team login".into();
                ci.kind = serde_json::from_str(
                    r#"{"type":"login","data":{"username":"ada",
        "password":"hunter2",
        "uris":[{"uri":"https://app.example.com"}]}}"#,
                )
                .unwrap();
                ci
            })
            .unwrap();
        let expires = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 86_400;

        // Default: guests OFF — new reveals refuse in plain language.
        let err = handle
            .peers()
            .export_guest_reveal(source_id, expires, false)
            .unwrap_err();
        assert!(format!("{err}").contains("Guest sharing is turned off"));

        // Flip the door open; new reveals export.
        let mut settings = handle.get_settings().unwrap();
        settings.guest_enabled = Some(true);
        settings.space_invite_authority = crate::vault::manifest::InviteAuthority::Owners;
        settings.allow_viewer_export = true;
        handle.save_settings(&settings).unwrap();
        let (guest_bytes, _passphrase) = handle
            .peers()
            .export_guest_reveal(source_id, expires, false)
            .unwrap();

        // Close the door again: new reveals refuse.
        let mut settings = handle.get_settings().unwrap();
        settings.guest_enabled = Some(false);
        handle.save_settings(&settings).unwrap();
        let err = handle
            .peers()
            .export_guest_reveal(source_id, expires, false)
            .unwrap_err();
        assert!(format!("{err}").contains("Guest sharing is turned off"));

        // The door is a policy, not a revocation: the reveal created while
        // open still opens — the file is self-contained.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let opened =
            crate::vault::reveals::open_guest_reveal(&guest_bytes, &_passphrase, now).unwrap();
        assert_eq!(opened.item_name, "Team login");

        // The settings survive the save/load cycle (settings.enc), and a
        // solo vault's founder passes the Owners invite-authority gate.
        let reloaded = handle.get_settings().unwrap();
        assert_eq!(reloaded.guest_enabled, Some(false));
        assert_eq!(
            reloaded.space_invite_authority,
            crate::vault::manifest::InviteAuthority::Owners
        );
        assert!(reloaded.allow_viewer_export);
        assert_eq!(reloaded.guest_enabled, Some(false));
        handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Viewer, None)
            .expect("founder invites under owners-only");
    }

    /// §6.5 trash_policy + restore_policy: the knob matrix. An Editor
    /// with a live Write grant trashes under the default
    /// (write_scope_can_trash) but restore refuses (restore_policy is
    /// admin-only by default). Flipping trash_policy to admins_only
    /// refuses the member's trash; the owner trashes and restores
    /// throughout. Bindings are swapped on one device (the rebind
    /// pattern) so role resolution is deterministic.
    #[test]
    fn access_review_reports_exposure_and_grants() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let work = handle.spaces_mut().collection_create("Work").unwrap();

        // Plant an Editor row and grant Write while live. The review
        // lists the grant under the collection.
        let member_id = uuid::Uuid::new_v4();
        let mk_row = |removed: Option<u64>| crate::vault::members::MemberFile {
            id: member_id,
            display_name: "Ed".into(),
            email: None,
            role: crate::vault::members::MemberRole::Editor,
            trust: crate::vault::members::TrustLevel::Channel,
            identity_signing_pubkey: Some(hex::encode([1u8; 32])),
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        crate::vault::members::write_member(dir.path(), &mk_row(None)).unwrap();
        handle
            .spaces_mut()
            .collection_grant(
                work,
                crate::vault::collections::GrantTarget::Member { id: member_id },
                crate::vault::collections::CollectionAccess::Write,
                None,
            )
            .unwrap();

        let report = handle.spaces().access_review().unwrap();
        assert_eq!(report["flipped"], serde_json::Value::Bool(false));
        let cols = report["collections"].as_array().unwrap();
        assert_eq!(cols.len(), 1);
        assert_eq!(cols[0]["name"], "Work");
        assert_eq!(
            cols[0]["grants"].as_array().unwrap()[0]["id"]
                .as_str()
                .unwrap(),
            member_id.to_string()
        );
        assert_eq!(report["exposure"].as_array().unwrap().len(), 0);
        assert_eq!(
            report["pending"]["access_requests"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        assert_eq!(report["outboxes"].as_array().unwrap().len(), 0);

        // Tombstone the row (the removal ceremonies prove the flow;
        // here only the report matters). The surviving grant row is
        // the S4-8 exposure: credentials to rotate.
        crate::vault::members::write_member(dir.path(), &mk_row(Some(1))).unwrap();
        let report = handle.spaces().access_review().unwrap();
        let exposure = report["exposure"].as_array().unwrap();
        assert_eq!(exposure.len(), 1);
        assert_eq!(
            exposure[0]["member_id"].as_str().unwrap(),
            member_id.to_string()
        );
        assert_eq!(exposure[0]["display_name"], "Ed");
        assert_eq!(exposure[0]["kind"], "removed");
        let hits = exposure[0]["collections"].as_array().unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["name"], "Work");
        assert_eq!(hits[0]["access"], "write");

        // Raw key material never enters the report.
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("content_key"));
        assert!(!text.contains("ck_wrapped"));
    }

    #[test]
    fn rotate_recovery_phrase_replaces_the_escrow() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Wrong password refuses before anything is written.
        let err = handle
            .keys_mut()
            .rotate_recovery_phrase("not-the-password")
            .unwrap_err();
        assert!(format!("{err}").contains("old master password incorrect"));

        // A correct rotation returns 24 words and the escrow opens for it.
        let phrase1 = handle.keys_mut().rotate_recovery_phrase(&password).unwrap();
        assert_eq!(phrase1.split_whitespace().count(), 24);

        fn unwrap_root_with(vault_path: &std::path::Path, phrase: &str) -> Result<Vec<u8>, String> {
            let parsed =
                crate::recovery::RecoveryPhrase::from_phrase(phrase).map_err(|e| format!("{e}"))?;
            let raw = std::fs::read_to_string(vault_path.join("meta/recovery.json"))
                .map_err(|e| format!("{e}"))?;
            crate::vault::keywrap::unwrap_recovery_json(&raw, &parsed)
                .map(|r| r.as_bytes().to_vec())
                .map_err(|e| format!("{e}"))
        }

        let root_before = handle_root_key_for_test(&handle);
        let opened = unwrap_root_with(&handle.path, &phrase1).unwrap();
        assert_eq!(opened, root_before);

        // A second rotation invalidates the first phrase: the old words no
        // longer unwrap the escrow, the new words do.
        let phrase2 = handle.keys_mut().rotate_recovery_phrase(&password).unwrap();
        assert_ne!(phrase1, phrase2);
        assert!(unwrap_root_with(&handle.path, &phrase1).is_err());
        let opened2 = unwrap_root_with(&handle.path, &phrase2).unwrap();
        assert_eq!(opened2, handle_root_key_for_test(&handle));

        // A flipped (team) Space refuses: its recovery contract is the
        // Space Recovery Kit, and the personal recovery would reset the
        // roster (review F6/F4).
        crate::vault::space_meta::write_shape_marker(dir.path(), 1).unwrap();
        let err = handle
            .keys_mut()
            .rotate_recovery_phrase(&password)
            .unwrap_err();
        assert!(
            format!("{err}").contains("Space Recovery Kit"),
            "team refusal: {err}"
        );
    }

    #[test]
    fn kit_recovery_enrolls_on_a_fresh_clone_and_unlocks() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let phrase = handle.spaces().space_recovery_kit_enable().unwrap();
        drop(handle);

        // A "fresh install" clone: sibling tempdir (never inside the
        // source tree), full recursive copy, kit file rides along.
        fn copy_vault(src: &std::path::Path, dst: &std::path::Path) {
            for entry in std::fs::read_dir(src).unwrap().flatten() {
                let ty = entry.file_type().unwrap();
                let to = dst.join(entry.file_name());
                if ty.is_dir() {
                    std::fs::create_dir_all(&to).unwrap();
                    copy_vault(&entry.path(), &to);
                } else {
                    std::fs::copy(entry.path(), &to).unwrap();
                }
            }
        }
        let clone_dir = tempfile::tempdir().unwrap();
        let clone_path = clone_dir.path().join("clone");
        std::fs::create_dir_all(&clone_path).unwrap();
        copy_vault(dir.path(), &clone_path);
        // A real fresh clone carries none of the OLD device's local
        // state (gitignored device files); strip them like git would.
        for local in [
            "meta/device-privkey.json",
            "meta/device-id",
            "meta/member-unlock.json",
        ] {
            let p = clone_path.join(local);
            if p.exists() {
                std::fs::remove_file(p).unwrap();
            }
        }
        assert!(!clone_path.join("meta/device-privkey.json").exists());

        // Recover: phrase + the recoverer's OWN new master password +
        // device name -> a fresh member row. Solo takeover: this vault
        // has exactly one live admin row (the founder), so the recovered
        // device takes ownership and the founder is tombstoned with the
        // reset-successor marker — phrase-only, no founding password.
        let device_id = crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone_path,
            &phrase,
            &password,
            "Recovered Mac",
        )
        .expect("recovery on a fresh clone");
        assert_eq!(
            crate::vault::members::member_role_for_device(&clone_path, device_id),
            Some(crate::vault::members::MemberRole::Owner)
        );
        // Exactly one live admin remains: the founder's tombstone points
        // at the recovered row.
        {
            let members = crate::vault::members::list_members(&clone_path).unwrap();
            let founder = members
                .iter()
                .find(|m| m.reset.is_some())
                .expect("founder tombstoned on solo takeover");
            assert_eq!(
                founder.reset.as_ref().map(|r| r.successor),
                members
                    .iter()
                    .find(|m| m.display_name == "Recovered Mac")
                    .map(|m| m.id)
            );
            assert_eq!(
                members
                    .iter()
                    .filter(|m| m.reset.is_none()
                        && m.removed.is_none()
                        && matches!(
                            m.role,
                            crate::vault::members::MemberRole::Owner
                                | crate::vault::members::MemberRole::Admin
                        ))
                    .count(),
                1
            );
        }

        // The recovered device unlocks through the member path with ITS
        // OWN password and still reaches the Root Key (the keywrap the
        // ceremony wrote unwraps under its device key).
        let mut clone = VaultHandle::open(&clone_path).unwrap();
        clone.unlock(&password).unwrap();
        assert!(clone.holds_root());
        drop(clone);

        // In-place re-recovery (review B1): running again on a device
        // that already holds keys succeeds, backing the old keys aside
        // instead of clobbering them.
        crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone_path,
            &phrase,
            &password,
            "again",
        )
        .unwrap();
        let backups: Vec<_> = std::fs::read_dir(clone_path.join("meta"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("device-privkey.json.bak."))
            .collect();
        assert!(!backups.is_empty(), "old keys backed up: {:?}", backups);

        // Wrong phrase refuses (a keystore-less clone: the phrase check
        // fires before anything else).
        let clone2_path = clone_dir.path().join("clone2");
        std::fs::create_dir_all(&clone2_path).unwrap();
        copy_vault(dir.path(), &clone2_path);
        for local in [
            "meta/device-privkey.json",
            "meta/device-id",
            "meta/member-unlock.json",
        ] {
            let p = clone2_path.join(local);
            if p.exists() {
                std::fs::remove_file(p).unwrap();
            }
        }
        let wrong = VaultHandle::open(&clone2_path).unwrap();
        let wrong_phrase = crate::recovery::RecoveryPhrase::generate()
            .unwrap()
            .phrase();
        let err = crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone2_path,
            &wrong_phrase,
            &password,
            "nope",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("does not open this vault's recovery kit"),
            "err: {err}"
        );
        drop(wrong);

        // A weak chosen password refuses at the floor — under the
        // phrase-only contract there is no "wrong" password to reject,
        // so the floor is what keeps the recovered device from becoming
        // the vault's weakest door.
        let err = crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone2_path,
            &phrase,
            "short",
            "nope",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("at least 8 characters"), "err: {err}");
        assert!(!clone2_path.join("meta/device-privkey.json").exists());

        // No kit refuses in plain language (remove the kit from the
        // same keystore-less clone).
        std::fs::remove_file(clone2_path.join("meta/recovery-kit.json")).unwrap();
        let err = crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone2_path,
            &phrase,
            &password,
            "third",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("No recovery kit"), "err: {err}");
    }

    #[test]
    fn single_keywrap_adoption_does_not_persist_foreign_id() {
        // BL0007: a key-less copy of a single-device vault must open via
        // the single-keywrap fallback WITHOUT writing the founder's
        // device id into meta/device-id. Persisting a foreign identity
        // let key-less clones claim another device's identity.
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("owner");
        let password = "owner-pass-1".to_string();
        let (handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&dir, &password, "Founder")
                .execute()
                .unwrap();
        drop(handle);

        let clone_dir = root.path().join("clone");
        fn copy_tree(src: &std::path::Path, dst: &std::path::Path) {
            std::fs::create_dir_all(dst).unwrap();
            for entry in std::fs::read_dir(src).unwrap().flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name == "device-id" || name == "device-privkey.json" || name == "pq-ratchet.json"
                {
                    continue;
                }
                let target = dst.join(&name);
                if entry.path().is_dir() {
                    copy_tree(&entry.path(), &target);
                } else {
                    std::fs::copy(entry.path(), target).unwrap();
                }
            }
        }
        copy_tree(&dir.join("meta"), &clone_dir.join("meta"));

        let clone = VaultHandle::open(&clone_dir).unwrap();
        let _ = clone;
        assert!(
            !clone_dir.join("meta/device-id").exists(),
            "single-keywrap adoption must not persist a foreign device id"
        );
        assert!(
            crate::vault::device_privkey::read_device_id(&clone_dir).is_none(),
            "no recorded identity may exist in the key-less clone"
        );
    }

    #[test]
    fn kit_recovered_device_publishes_and_peers_accept() {
        // Git-initialized vault (create_test_vault skips git; the sync
        // flow under test needs a repo).
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("owner");
        let password = "owner-pass-123".to_string();
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&dir, &password, "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock(&password).unwrap();
        let phrase = handle.spaces().space_recovery_kit_enable().unwrap();
        let owner_seal = handle.devkey_seal();
        let device_o = handle.device_id.to_string();
        let engine_o = crate::sync::engine::SyncEngine::new(&dir, &device_o, owner_seal.as_deref());
        let repo_o = engine_o.open_repo().unwrap();
        // The kit file must be committed BEFORE the clone, or the
        // peers' parent-tree lookup finds no verifier.
        engine_o.commit_all(&repo_o, "kit").unwrap();

        // Bare remote; owner pushes.
        let remote_dir = tempfile::tempdir().unwrap();
        let remote_path = remote_dir.path().join("remote.git");
        git2::Repository::init_opts(
            &remote_path,
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        repo_o
            .remote("origin", remote_path.to_str().unwrap())
            .unwrap();
        engine_o.push(&repo_o, "origin").unwrap();

        // A real fresh clone: origin = the bare remote, no device keys.
        let clone_dir = tempfile::tempdir().unwrap();
        let clone_path = clone_dir.path().join("clone");
        git2::Repository::clone(remote_path.to_str().unwrap(), &clone_path).unwrap();
        assert!(!clone_path.join("meta/device-privkey.json").exists());

        // Recover on the clone (phrase + master password), unlock.
        let device_id = crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            &clone_path,
            &phrase,
            &password,
            "Recovered Mac",
        )
        .expect("recovery on a fresh clone");
        let mut clone = VaultHandle::open(&clone_path).unwrap();
        clone.unlock(&password).unwrap();

        // The recovered device commits an entry. Its engine signs with
        // the KIT phrase's key (the sealed recovery-signer.key), not
        // the fresh device key no roster carries yet.
        assert!(clone_path.join("meta/recovery-signer.key").exists());
        let clone_seal = clone.devkey_seal();
        let engine_r = crate::sync::engine::SyncEngine::new(
            &clone_path,
            &device_id.to_string(),
            clone_seal.as_deref(),
        );
        let input = CipherInput {
            name: "FromRecovered".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("recovered@example.com".into()),
                password: Some("kit-published".into()),
                uris: vec![],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        clone.ciphers_mut().add_cipher(&input).unwrap();
        let repo_r = engine_r.open_repo().unwrap();
        engine_r
            .commit_all(&repo_r, "recovered device entry")
            .unwrap();
        engine_r.push(&repo_r, "origin").unwrap();
        // First successful push publishes the device into the roster
        // (its registry entry rode the commit) and clears the kit
        // signer, so later commits sign with the device key.
        assert!(
            !clone_path.join("meta/recovery-signer.key").exists(),
            "the recovery signer must clear after the first successful push"
        );

        // The OWNER pulls: the kit-signed commit verifies under the
        // kit file's verifier key (the signing key is in no roster).
        engine_o.pull(&repo_o, "origin").unwrap();
        assert!(
            handle
                .ciphers()
                .list_cipher_meta()
                .unwrap()
                .iter()
                .any(|m| m.name == "FromRecovered"),
            "the owner must see the recovered device's entry"
        );

        // Clone-path verification: a FRESH clone of the remote verifies
        // the whole history, kit-signed commit included.
        let clone2 = clone_dir.path().join("clone2");
        git2::Repository::clone(remote_path.to_str().unwrap(), &clone2).unwrap();
        let engine_c2 = crate::sync::engine::SyncEngine::new(&clone2, "verify-only", None);
        let repo_c2 = engine_c2.open_repo().unwrap();
        crate::sync::engine::SyncEngine::verify_fetched_history(
            &repo_c2,
            crate::sync::engine::ProofMode::Structural,
            None,
        )
        .expect("a fresh clone must verify history containing a kit-signed commit");
    }

    #[test]
    fn recovery_kit_survives_rotation_and_refuses_members() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Enable: a 24-word phrase comes back exactly once.
        let phrase = handle.spaces().space_recovery_kit_enable().unwrap();
        assert_eq!(phrase.split_whitespace().count(), 24);
        assert!(handle.spaces().space_recovery_kit_status().unwrap());

        // The phrase unwraps the live Root Key.
        let live_root = handle_root_key_for_test(&handle);
        let recovered =
            crate::vault::recovery_kit::recover_root_from_kit(dir.path(), handle.vault_id, &phrase)
                .unwrap();
        assert_eq!(recovered.as_bytes(), live_root.as_slice());

        // Rotation rewraps the kit: the SAME phrase recovers the NEW root.
        handle.keys_mut().rotate_root_key().unwrap();
        let new_root = handle_root_key_for_test(&handle);
        assert_ne!(new_root, live_root);
        let recovered =
            crate::vault::recovery_kit::recover_root_from_kit(dir.path(), handle.vault_id, &phrase)
                .unwrap();
        assert_eq!(recovered.as_bytes(), new_root.as_slice());

        // A bound Editor manages nothing kit-related.
        let device_id = handle.device_id;
        let members_dir = dir.path().join("meta/members");
        let mut owner_member_id = None;
        for entry in std::fs::read_dir(&members_dir).unwrap().flatten() {
            let binding = entry
                .path()
                .join("devices")
                .join(format!("{device_id}.json"));
            if binding.exists() {
                owner_member_id = Some(
                    entry
                        .path()
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                );
                std::fs::remove_file(binding).unwrap();
            }
        }
        let owner_member_id =
            uuid::Uuid::parse_str(&owner_member_id.expect("genesis binding")).unwrap();
        let editor_id = uuid::Uuid::new_v4();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: editor_id,
                display_name: "Ed".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Channel,
                identity_signing_pubkey: Some(hex::encode([1u8; 32])),
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: editor_id,
                extra: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(
            crate::vault::members::member_role_for_device(dir.path(), device_id),
            Some(crate::vault::members::MemberRole::Editor)
        );
        let err = handle
            .spaces()
            .space_recovery_kit_enable()
            .unwrap_err()
            .to_string();
        assert!(err.contains("Only the owner or an admin"), "err: {err}");
        let err = handle
            .spaces()
            .space_recovery_kit_disable()
            .unwrap_err()
            .to_string();
        assert!(err.contains("Only the owner or an admin"), "err: {err}");

        // Rebind back to the owner row (the Editor binding must go first
        // so role resolution finds exactly one binding).
        std::fs::remove_file(
            dir.path()
                .join("meta/members")
                .join(editor_id.to_string())
                .join("devices")
                .join(format!("{device_id}.json")),
        )
        .unwrap();
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: owner_member_id,
                extra: Default::default(),
            },
        )
        .unwrap();
        assert!(handle.spaces().space_recovery_kit_disable().unwrap());
        assert!(!handle.spaces().space_recovery_kit_status().unwrap());
    }

    #[test]
    fn solo_kit_recovery_binds_owner_and_tombstones_the_founder() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let phrase = secrets.recovery_phrase.phrase();
        drop(handle);

        // Fresh-device simulation: the recoverer's machine has no local
        // device key (the brick guard must see a clean install).
        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();
        crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            dir.path(),
            &phrase,
            "recovered-password",
            "recovered-device",
        )
        .unwrap();

        // Solo takeover: the recovered device owns the vault; the founder
        // row is tombstoned with the reset-successor marker.
        let members = crate::vault::members::list_members(dir.path()).unwrap();
        let founder = members
            .iter()
            .find(|m| m.reset.is_some())
            .expect("founder row must be tombstoned");
        let successor = members
            .iter()
            .find(|m| Some(m.id) == founder.reset.as_ref().map(|r| r.successor))
            .expect("successor row must exist");
        assert_eq!(successor.role, crate::vault::members::MemberRole::Owner);
        assert_eq!(successor.display_name, "recovered-device");
        let live_admins = members
            .iter()
            .filter(|m| {
                m.reset.is_none()
                    && m.removed.is_none()
                    && matches!(
                        m.role,
                        crate::vault::members::MemberRole::Owner
                            | crate::vault::members::MemberRole::Admin
                    )
            })
            .count();
        assert_eq!(live_admins, 1);

        // The recovered device unlocks with the NEW password.
        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        reopened.unlock("recovered-password").unwrap();
    }

    #[test]
    fn multi_admin_kit_recovery_stays_admin_beside_survivors() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let phrase = secrets.recovery_phrase.phrase();
        let founder_id = {
            let bindings_device = handle.device_id;
            crate::vault::members::member_id_for_device(dir.path(), bindings_device)
                .expect("founder member row")
        };
        drop(handle);

        // A second live admin (a surviving guardian/device).
        let survivor_id = uuid::Uuid::new_v4();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: survivor_id,
                display_name: "survivor".into(),
                email: None,
                role: crate::vault::members::MemberRole::Admin,
                trust: crate::vault::members::TrustLevel::Channel,
                identity_signing_pubkey: Some(hex::encode([2u8; 32])),
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();

        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();
        crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            dir.path(),
            &phrase,
            "recovered-password",
            "recovered-device",
        )
        .unwrap();

        // With a survivor present the recovered device joins as Admin and
        // the founder row stays untouched (multi-admin rule unchanged).
        let members = crate::vault::members::list_members(dir.path()).unwrap();
        let founder = members
            .iter()
            .find(|m| m.id == founder_id)
            .expect("founder row");
        assert!(
            founder.reset.is_none(),
            "survivor rule keeps the founder row live"
        );
        let recovered_row = members
            .iter()
            .find(|m| m.display_name == "recovered-device")
            .expect("recovered row");
        assert_eq!(recovered_row.role, crate::vault::members::MemberRole::Admin);
    }

    #[test]
    fn in_place_recovery_replaces_local_keys_and_restores_identity() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let phrase = secrets.recovery_phrase.phrase();
        drop(handle);

        // In-place recovery (review B1): the device keeps its key file;
        // recovery must back it up, not refuse, and restore the identity
        // seed from the escrow (review S3).
        assert!(dir.path().join("meta/device-privkey.json").exists());
        crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            dir.path(),
            &phrase,
            "recovered-password",
            "recovered-device",
        )
        .unwrap();

        let kept: Vec<_> = std::fs::read_dir(dir.path().join("meta"))
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("device-privkey.json.bak."))
            .collect();
        assert_eq!(kept.len(), 1, "old keys backed up, not deleted: {kept:?}");

        // The SAME folder unlocks with the NEW password and carries a
        // restored identity (shared-folder grant wraps stay readable).
        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        reopened.unlock("recovered-password").unwrap();
        match &reopened.state {
            VaultState::Unlocked(u) => {
                // Identity continuity: the escrow unwrap must restore the
                // founder identity so collection grant wraps stay
                // readable (review S3). The row pubkey stays None until
                // the normal rotation flow publishes it.
                assert!(u.identity.is_some(), "identity restored from escrow");
            }
            VaultState::Locked => panic!("expected unlocked"),
        }
    }

    #[test]
    fn kit_recovery_refuses_swapped_canary_without_writes() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let phrase = secrets.recovery_phrase.phrase();
        drop(handle);

        let canary_path = dir.path().join("meta/rk-canary.enc");
        std::fs::write(&canary_path, b"swapped").unwrap();
        let members_before = crate::vault::members::list_members(dir.path())
            .unwrap()
            .len();
        let unlock_before = std::fs::read(dir.path().join("meta/member-unlock.json")).ok();

        assert!(
            crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
                dir.path(),
                &phrase,
                "recovered-password",
                "recovered-device",
            )
            .is_err()
        );

        assert_eq!(std::fs::read(&canary_path).unwrap(), b"swapped");
        assert_eq!(
            crate::vault::members::list_members(dir.path())
                .unwrap()
                .len(),
            members_before
        );
        assert_eq!(
            std::fs::read(dir.path().join("meta/member-unlock.json")).ok(),
            unlock_before
        );
    }

    #[test]
    fn wrong_phrase_recovery_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let _ = secrets;
        drop(handle);

        let wrong = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let members_before = crate::vault::members::list_members(dir.path())
            .unwrap()
            .len();
        let unlock_before = std::fs::read(dir.path().join("meta/member-unlock.json")).ok();
        let signer_before = std::fs::read(dir.path().join("meta/recovery-signer.key")).ok();

        assert!(
            crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
                dir.path(),
                wrong,
                "recovered-password",
                "recovered-device",
            )
            .is_err()
        );

        assert_eq!(
            crate::vault::members::list_members(dir.path())
                .unwrap()
                .len(),
            members_before
        );
        assert_eq!(
            std::fs::read(dir.path().join("meta/member-unlock.json")).ok(),
            unlock_before
        );
        assert_eq!(
            std::fs::read(dir.path().join("meta/recovery-signer.key")).ok(),
            signer_before
        );
    }

    #[test]
    fn solo_takeover_requires_a_single_live_row() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let phrase = secrets.recovery_phrase.phrase();
        drop(handle);

        // One live admin (the founder) plus one live Member row: the
        // only-admin rule alone would hand ownership to whoever holds
        // the phrase; the single-live-row requirement keeps it Admin.
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: uuid::Uuid::new_v4(),
                display_name: "plain-member".into(),
                email: None,
                role: crate::vault::members::MemberRole::Viewer,
                trust: crate::vault::members::TrustLevel::Channel,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();

        std::fs::remove_file(dir.path().join("meta/device-privkey.json")).unwrap();
        crate::vault::space_access::SpaceAccessView::recover_device_with_kit(
            dir.path(),
            &phrase,
            "recovered-password",
            "recovered-device",
        )
        .unwrap();

        let members = crate::vault::members::list_members(dir.path()).unwrap();
        let founder = members
            .iter()
            .find(|m| m.reset.is_none() && m.role == crate::vault::members::MemberRole::Owner)
            .expect("founder owner row stays live");
        assert!(founder.reset.is_none());
        let recovered_row = members
            .iter()
            .find(|m| m.display_name == "recovered-device")
            .unwrap();
        assert_eq!(recovered_row.role, crate::vault::members::MemberRole::Admin);
    }

    #[test]
    fn phrase_rotation_replaces_the_kit() {
        let dir = tempfile::tempdir().unwrap();
        let (mut handle, secrets) = crate::vault::creation::VaultCreator::new(
            dir.path(),
            "original-password",
            "test-device",
        )
        .kdf_profile(KdfProfile::MobileLow)
        .initialize_git(false)
        .execute()
        .unwrap();
        let old_phrase = secrets.recovery_phrase.phrase();
        handle.unlock("original-password").unwrap();

        let new_phrase = handle
            .keys_mut()
            .rotate_recovery_phrase("original-password")
            .unwrap();
        assert_ne!(old_phrase, new_phrase);

        // The retired phrase opens nothing; the new one recovers the same
        // live Root Key from BOTH escrows.
        assert!(
            crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &old_phrase).is_err()
        );
        crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &new_phrase).unwrap();
        let live_root = handle.unlocked().root().unwrap().clone();
        let recovered = crate::vault::recovery_kit::recover_root_from_kit(
            dir.path(),
            handle.vault_id,
            &new_phrase,
        )
        .unwrap();
        assert_eq!(recovered.as_bytes(), live_root.as_bytes());
        // The kit half specifically must reject the retired phrase (T1):
        // verify_recovery_phrase reads recovery.json, so without this the
        // test would pass even if the kit were never re-wrapped.
        assert!(
            crate::vault::recovery_kit::recover_root_from_kit(
                dir.path(),
                handle.vault_id,
                &old_phrase
            )
            .is_err()
        );
    }

    #[test]
    fn trash_and_restore_policies_gate_members() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Defaults from the §6.5 table.
        let settings = handle.get_settings().unwrap();
        assert_eq!(
            settings.trash_policy,
            crate::vault::manifest::TrashPolicy::WriteScopeCanTrash
        );
        assert_eq!(
            settings.restore_policy,
            crate::vault::manifest::RestorePolicy::AdminsOnly
        );

        let work = handle.spaces_mut().collection_create("Work").unwrap();
        let mk_login = |name: &str| {
            let mut ci = crate::types::CipherInput::default();
            ci.name = name.into();
            ci.kind = serde_json::from_str(
                r#"{"type":"login","data":{"username":"ada","password":"pw"}}"#,
            )
            .unwrap();
            ci
        };
        let t1 = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk_login("One"), Some(work))
            .unwrap();
        let t2 = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk_login("Two"), Some(work))
            .unwrap();

        // Plant the member row and grant Write while this device is
        // still the owner (the grant needs the SGK).
        let member_id = uuid::Uuid::new_v4();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: member_id,
                display_name: "Ed".into(),
                email: None,
                role: crate::vault::members::MemberRole::Editor,
                trust: crate::vault::members::TrustLevel::Channel,
                identity_signing_pubkey: Some(hex::encode([1u8; 32])),
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        handle
            .spaces_mut()
            .collection_grant(
                work,
                crate::vault::collections::GrantTarget::Member { id: member_id },
                crate::vault::collections::CollectionAccess::Write,
                None,
            )
            .unwrap();

        // Rebind this device to the Editor row (strip the genesis
        // binding first so role resolution is deterministic).
        let device_id = handle.device_id;
        let members_dir = dir.path().join("meta/members");
        let mut owner_member_id = None;
        for entry in std::fs::read_dir(&members_dir).unwrap().flatten() {
            let devices = entry.path().join("devices");
            let binding = devices.join(format!("{device_id}.json"));
            if binding.exists() {
                owner_member_id = Some(
                    entry
                        .path()
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .to_string(),
                );
                std::fs::remove_file(binding).unwrap();
            }
        }
        let owner_member_id =
            uuid::Uuid::parse_str(&owner_member_id.expect("genesis binding for this device"))
                .unwrap();
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id,
                extra: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(
            crate::vault::members::member_role_for_device(dir.path(), device_id),
            Some(crate::vault::members::MemberRole::Editor)
        );

        // Default trash_policy: an Editor with a live Write grant trashes.
        handle.ciphers().delete_cipher(t1).unwrap();

        // Default restore_policy: the same member's restore refuses.
        let err = handle.ciphers().restore_cipher(t1).unwrap_err().to_string();
        assert!(err.contains("Restoring is limited to admins"), "err: {err}");

        // Flip trash_policy to admins_only; the member's trash refuses.
        let mut settings = handle.get_settings().unwrap();
        settings.trash_policy = crate::vault::manifest::TrashPolicy::AdminsOnly;
        handle.save_settings(&settings).unwrap();
        let err = handle.ciphers().delete_cipher(t2).unwrap_err().to_string();
        assert!(err.contains("Trashing is limited to admins"), "err: {err}");
        assert!(handle.ciphers().restore_cipher(t1).is_err());
        // §4.4: permanent deletion of trashed entries is admin-surface —
        // the editor cannot purge t1 from trash either.
        let err = handle.ciphers().delete_cipher(t1).unwrap_err().to_string();
        assert!(
            err.contains("Purging entries is limited to admins"),
            "err: {err}"
        );

        // Back to the owner: settings persist across the rebind, the
        // owner trashes under admins_only and restores (restore_policy).
        std::fs::remove_file(
            members_dir
                .join(member_id.to_string())
                .join("devices")
                .join(format!("{device_id}.json")),
        )
        .unwrap();
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: owner_member_id,
                extra: Default::default(),
            },
        )
        .unwrap();
        assert_eq!(
            handle.get_settings().unwrap().trash_policy,
            crate::vault::manifest::TrashPolicy::AdminsOnly
        );
        handle.ciphers().delete_cipher(t2).unwrap();
        handle.ciphers().restore_cipher(t1).unwrap();
        assert!(handle.ciphers().get_cipher(t1).is_ok());
    }

    #[test]
    fn rotation_reseals_space_meta_store() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Prepare mints the SMK store (owner genesis carries a wrap
        // pubkey per D35; either way prepare succeeds).
        let report = handle.spaces_mut().space_prepare().unwrap();
        assert!(report.smk_fresh);
        let pre_rotation_root = RootKey::from_bytes(
            handle_root_key_for_test(&handle)
                .try_into()
                .expect("root 64 bytes"),
        );
        let smk_before =
            crate::vault::space_meta::open_store(dir.path(), &pre_rotation_root).unwrap();

        // Rotation re-seals the store under the new root; the SMK is
        // unchanged (wraps keep opening to the same key).
        handle.keys_mut().rotate_root_key().unwrap();
        let new_root = RootKey::from_bytes(
            handle_root_key_for_test(&handle)
                .try_into()
                .expect("root 64 bytes"),
        );
        let smk_after = crate::vault::space_meta::open_store(dir.path(), &new_root).unwrap();
        assert_eq!(*smk_after, *smk_before);
        // The pre-rotation root no longer opens the re-sealed store
        // (review F7).
        assert!(crate::vault::space_meta::open_store(dir.path(), &pre_rotation_root).is_err());
        let st = handle.spaces().space_status().unwrap();
        assert!(st.prepared);
    }

    #[test]
    fn rotation_covers_all_artifacts() {
        use crate::types::{GeneratorHistoryEntry, GeneratorKind, GeneratorParams};

        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let vault_id_str = handle.vault_id.to_string();
        let device_id = handle.device_id;
        let old_epoch = match &handle.state {
            VaultState::Unlocked(u) => u.current_epoch,
            VaultState::Locked => panic!("locked"),
        };
        let old_root = handle_root_key_for_test(&handle);

        // Folder + tag + settings + generator history + profile.
        let _folder_id = handle.ciphers_mut().create_folder("folders-f").unwrap();
        handle.ciphers_mut().create_tag("art-tag").unwrap();
        let mut settings = handle.get_settings().unwrap();
        settings.lang = Some("es".to_string());
        handle.save_settings(&settings).unwrap();
        handle
            .ciphers()
            .add_generator_history_entry(GeneratorHistoryEntry {
                value: "gen-pw".into(),
                kind: GeneratorKind::Password,
                params: GeneratorParams {
                    length: 20,
                    upper: true,
                    numbers: true,
                    symbols: false,
                    separator: None,
                },
                created_at: 1_700_000_000,
            })
            .unwrap();
        handle
            .save_profile(&crate::vault::manifest::UserProfile {
                display_name: Some("P5c Tester".into()),
                subtitle: None,
                avatar_ext: None,
            })
            .unwrap();

        // Cipher with one attachment blob on disk.
        let attach_uuid = uuid::Uuid::new_v4();
        let cipher_id = handle
            .ciphers_mut()
            .add_cipher(&crate::types::CipherInput {
                name: "with-attach".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![crate::vault::attachment::AttachmentMeta {
                    id: attach_uuid.to_string(),
                    filename: "secret.txt".into(),
                    size: 8,
                    encrypted_size: 0,
                    mime_type: "text/plain".into(),
                    created_at: 0,
                    blob_sha256: String::new(),
                }],
                archived: false,
                tags: vec![],
            })
            .unwrap();
        let old_item_key = CiphersView::derive_item_key_from_root(
            &crate::keys::hierarchy::RootKey::from_bytes(old_root.clone().try_into().unwrap()),
            cipher_id,
            old_epoch,
        );
        let attach_dir = dir
            .path()
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments");
        std::fs::create_dir_all(&attach_dir).unwrap();
        let attach_blob = crate::vault::attachment::encrypt_attachment(
            handle.vault_id,
            cipher_id,
            attach_uuid,
            old_item_key.as_bytes(),
            b"filedata",
            old_epoch,
            1,
        )
        .unwrap();
        std::fs::write(attach_dir.join(format!("{attach_uuid}.enc")), attach_blob).unwrap();

        // Legacy contact armed: store plus a layer blob sealed under the
        // OLD root, with the record signing key inside the store.
        use crate::legacy;
        let mut legacy_ek = [0u8; 32];
        rand::RngExt::fill(&mut rand::rng(), &mut legacy_ek);
        let legacy_seed = rand::random::<[u8; 32]>();
        let legacy_lk = ed25519_dalek::SigningKey::from_bytes(&legacy_seed);
        let kit_id = "33333333-3333-3333-3333-333333333333";
        let layer_packed = legacy::seal_layer(
            &legacy_ek,
            &old_root.clone().try_into().unwrap(),
            &vault_id_str,
            kit_id,
            old_epoch,
        )
        .unwrap();
        legacy::save_layer(dir.path(), kit_id, &layer_packed).unwrap();
        let mut legacy_record = legacy::LegacyRecord {
            version: 1,
            vault_id: vault_id_str.clone(),
            kit_id: kit_id.to_string(),
            state: legacy::LegacyState::Armed,
            reason: None,
            seq: 1,
            epoch: old_epoch,
            window_days: 30,
            created_day: old_epoch,
            lk_public_hash: String::new(),
            ek_check: legacy::ek_check(&legacy_ek, kit_id).unwrap(),
            layer_hash: {
                use sha2::Digest;
                hex::encode(sha2::Sha256::digest(layer_packed.as_bytes()))
            },
            deploy_key_fingerprint: "SHA256:test".into(),
            repo_url_hash: String::new(),
            signer_device_id: device_id.to_string(),
            owner_signature: None,
        };
        legacy::sign_record(&mut legacy_record, &legacy_lk).unwrap();
        legacy::save_record(dir.path(), &legacy_record).unwrap();
        let store = legacy::LegacyStore {
            kit_id: kit_id.to_string(),
            lk_seed: hex::encode(legacy_lk.to_bytes()),
            ek: hex::encode(legacy_ek),
            kit_letter: String::new(),
            kit_armor: String::new(),
            deploy_key_fingerprint: "SHA256:test".into(),
            forge_key_id: None,
            provider: crate::providers::types::Provider::GitHub,
            owner: String::new(),
            repo: String::new(),
            origin_url: String::new(),
        };
        legacy::save_store(dir.path(), &old_root.clone().try_into().unwrap(), &store).unwrap();

        // ── Rotate ──
        handle.keys_mut().rotate_root_key().unwrap();

        let new_root = handle_root_key_for_test(&handle);
        assert_ne!(new_root, old_root);
        let new_epoch = match &handle.state {
            VaultState::Unlocked(u) => u.current_epoch,
            VaultState::Locked => panic!("locked"),
        };
        assert_eq!(new_epoch, old_epoch + 1);

        // Metadata artifacts readable at the new epoch.
        assert!(
            handle
                .ciphers()
                .list_folders()
                .unwrap()
                .iter()
                .any(|f| f.name == "folders-f")
        );
        assert!(
            handle
                .ciphers()
                .list_tags()
                .unwrap()
                .contains(&"art-tag".to_string())
        );
        assert_eq!(handle.get_settings().unwrap().lang, Some("es".to_string()));
        let history = handle.ciphers().load_generator_history().unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].value, "gen-pw");
        assert_eq!(
            handle.load_profile().unwrap().display_name,
            Some("P5c Tester".to_string())
        );

        // Attachment blob decrypts with the NEW item key.
        let new_item_key = CiphersView::derive_item_key_from_root(
            &crate::keys::hierarchy::RootKey::from_bytes(new_root.clone().try_into().unwrap()),
            cipher_id,
            new_epoch,
        );
        let enc_blob = std::fs::read(attach_dir.join(format!("{attach_uuid}.enc"))).unwrap();
        let plaintext = crate::vault::attachment::decrypt_attachment(
            handle.vault_id,
            cipher_id,
            attach_uuid,
            new_item_key.as_bytes(),
            &enc_blob,
        )
        .unwrap();
        assert_eq!(plaintext.as_slice(), b"filedata");

        // B3: the hash pin tracks the ROTATED ciphertext — metadata at
        // the new epoch must pin exactly the bytes now on disk.
        let rotated = handle.ciphers().get_cipher(cipher_id).unwrap();
        let crate::vault::handle::CipherRead::Decrypted(rotated_cipher) = rotated else {
            panic!("expected a decrypted cipher after rotation");
        };
        let rotated_meta = rotated_cipher
            .attachments
            .iter()
            .find(|a| a.id == attach_uuid.to_string())
            .unwrap();
        assert_eq!(
            rotated_meta.blob_sha256,
            crate::vault::attachment::blob_sha256(&enc_blob)
        );

        // The legacy layer opens under the NEW root at the new epoch, the
        // record was re-signed with a bumped seq, and the store re-sealed.
        let legacy_record = legacy::load_record(dir.path(), kit_id).unwrap().unwrap();
        assert_eq!(legacy_record.epoch, new_epoch);
        assert!(legacy_record.seq > 1);
        let new_packed = legacy::load_layer(dir.path(), kit_id).unwrap().unwrap();
        let opened =
            legacy::open_layer(&legacy_ek, &new_packed, &vault_id_str, kit_id, new_epoch).unwrap();
        assert_eq!(opened.as_slice(), new_root.as_slice());
        let reopened = legacy::load_store(dir.path(), &new_root.clone().try_into().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(reopened.kit_id, kit_id);
    }

    /// P1a: the identity is generated at creation, sealed in
    /// meta/identity.enc (passphrase fallback on keystore-less test envs),
    /// escrowed under the recovery pubkey, loads on unlock, and rotates
    /// (new seed, escrow re-wrapped, sealed file rewritten).
    #[test]
    fn identity_lifecycle_seal_load_rotate() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();

        // Locked: identity not cached yet.
        assert!(handle.identity().is_none());

        handle.unlock(&password).unwrap();

        // Creation wrote the sealed identity + escrow + meta.
        assert!(dir.path().join("meta/identity.enc").exists());
        assert!(dir.path().join("meta/identity-escrow.json").exists());
        assert!(dir.path().join("meta/identity-meta.json").exists());

        // Loaded on unlock (passphrase-fallback mode in the keystore-less
        // test environment).
        let first_seed = handle.identity().unwrap().seed();
        let seed_before = handle.identity().unwrap().seed();
        assert_eq!(seed_before, first_seed);

        // Rotate: new seed, escrow re-wrapped to the recovery pubkey.
        handle.keys_mut().rotate_identity().unwrap();
        let seed_after = handle.identity().unwrap().seed();
        assert_ne!(seed_before, seed_after, "rotation must replace the seed");

        // Locked + unlocked again: the NEW identity loads from disk.
        handle.lock();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        assert_eq!(
            handle.identity().unwrap().seed(),
            seed_after,
            "post-rotation identity must persist across lock/unlock"
        );
    }

    /// BL0126: the test keystore accepts only pre-registered keys, so
    /// concurrent unlock tests that attempt the passphrase migration
    /// fail harmlessly instead of flipping their meta files.
    #[derive(Default)]
    struct TestKeystore {
        allow: std::sync::Mutex<std::collections::HashSet<String>>,
        prefixes: std::sync::Mutex<Vec<String>>,
        store: std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }

    impl TestKeystore {
        fn allow(&self, key: &str) {
            self.allow.lock().unwrap().insert(key.to_string());
        }

        fn allow_prefix(&self, prefix: &str) {
            self.prefixes.lock().unwrap().push(prefix.to_string());
        }

        fn secret(&self, key: &str) -> Vec<u8> {
            self.store
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .unwrap_or_default()
        }
    }

    impl crate::vault::creation::SecureKeystore for TestKeystore {
        fn store_secret(&self, key: &str, secret: &[u8]) -> Result<(), BaluardError> {
            let allowed = self.allow.lock().unwrap().contains(key)
                || self
                    .prefixes
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|p| key.starts_with(p.as_str()));
            if !allowed {
                return Err(VaultError::Metadata("test keystore: key not allowed".into()).into());
            }
            self.store
                .lock()
                .unwrap()
                .insert(key.to_string(), secret.to_vec());
            Ok(())
        }

        fn get_secret(&self, key: &str) -> Result<Vec<u8>, BaluardError> {
            self.store
                .lock()
                .unwrap()
                .get(key)
                .cloned()
                .ok_or_else(|| VaultError::Metadata("test keystore: missing".into()).into())
        }
    }

    fn identity_meta(dir: &std::path::Path) -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(dir.join("meta/identity-meta.json")).unwrap())
            .unwrap()
    }

    /// BL0126: an explicit (test-only) creation keystore seals the
    /// identity under a keystore key, and a passphrase-sealed
    /// single-device vault migrates at the next unlock once the global
    /// keystore is present: the synced blob re-seals under the
    /// keystore key, the passphrase salt stays in the meta, and a
    /// device-local passphrase fallback copy is written beside it.
    #[serial]
    #[test]
    fn keystore_identity_sealing_and_passphrase_migration() {
        // Part 1: keystore-backed creation.
        let dir = tempfile::tempdir().unwrap();
        let mock = std::sync::Arc::new(TestKeystore::default());
        // Identity keys are allowed by prefix; the device keys stay
        // denied, which also exercises the sealed-file device fallback.
        mock.allow_prefix("identity:");
        let (_handle, _secrets) =
            creation::VaultCreator::new(dir.path(), "original-password", "test-device")
                .kdf_profile(KdfProfile::MobileLow)
                .keystore(mock.as_ref())
                .initialize_git(false)
                .execute()
                .unwrap();
        let meta = identity_meta(dir.path());
        assert_eq!(meta["mode"].as_str(), Some("keystore"));
        // Explicit-keystore creation mints a random wrap key: no
        // passphrase may derive it.
        assert!(
            meta["salt_hex"].is_null(),
            "no passphrase wrap key may exist"
        );
        let key_name = meta["keystore_key"].as_str().unwrap().to_string();
        let sealed = std::fs::read(dir.path().join("meta/identity.enc")).unwrap();
        let wrap: [u8; 32] = mock.secret(&key_name).try_into().unwrap();
        assert!(crate::vault::identity::open_identity(&wrap, &sealed).is_ok());

        // Part 2: passphrase-mode vault migrates at unlock.
        let (dir2, password) = create_test_vault();
        let meta2 = identity_meta(dir2.path());
        assert_eq!(meta2["mode"].as_str(), Some("passphrase"));
        let key2 = meta2["keystore_key"].as_str().unwrap().to_string();
        // The guard restores the global (also on panic) so other tests
        // in this process never see a keystore.
        struct RestoreKeystore;
        impl Drop for RestoreKeystore {
            fn drop(&mut self) {
                crate::vault::creation::clear_global_keystore();
            }
        }
        let _guard = RestoreKeystore;
        mock.allow(&key2);
        crate::vault::creation::set_global_keystore(
            mock.clone() as std::sync::Arc<dyn crate::vault::creation::SecureKeystore>
        );
        let mut handle = VaultHandle::open(dir2.path()).unwrap();
        handle.unlock(&password).unwrap();
        let meta2b = identity_meta(dir2.path());
        assert_eq!(meta2b["mode"].as_str(), Some("keystore"));
        // The passphrase salt is PRESERVED: the device-local fallback
        // copy is sealed under exactly this key.
        assert!(!meta2b["salt_hex"].is_null(), "fallback salt must survive");
        let seeded = handle.identity().expect("identity loaded").seed();
        let sealed2 = std::fs::read(dir2.path().join("meta/identity.enc")).unwrap();
        let wrap2: [u8; 32] = mock.secret(&key2).try_into().unwrap();
        let reopened = crate::vault::identity::open_identity(&wrap2, &sealed2).unwrap();
        assert_eq!(reopened.seed(), seeded, "migration preserves the seed");

        // Device-local fallback copy: passphrase-sealed beside the
        // synced blob, never synced.
        let local_sealed = std::fs::read(dir2.path().join("meta/identity-local.enc")).unwrap();
        let params = VaultHandle::identity_passphrase_params(&meta2b).unwrap();
        let local_key = kdf::derive_kek(&password, &params).unwrap();
        let local_keys = crate::vault::identity::open_identity(&local_key, &local_sealed).unwrap();
        assert_eq!(
            local_keys.seed(),
            seeded,
            "fallback opens with the passphrase"
        );

        // Part 3 (BL0126 review A): rotation right after the migration
        // re-seals under the session's (now keystore) wrap key, so the
        // next unlock must still open the identity with the SAME
        // keystore key.
        handle.keys_mut().rotate_identity().unwrap();
        let seed_after = handle.identity().unwrap().seed();
        assert_ne!(seed_after, seeded, "rotation must replace the seed");
        // BL0126 review 3a: the fallback held the RETIRED seed; rotation
        // must drop it rather than let a later keyring-loss unlock
        // resurrect the old identity.
        assert!(
            !dir2.path().join("meta/identity-local.enc").exists(),
            "rotation must drop the stale fallback copy"
        );
        handle.lock();
        drop(handle);
        let mut h3 = VaultHandle::open(dir2.path()).unwrap();
        h3.unlock(&password).unwrap();
        assert_eq!(h3.identity().unwrap().seed(), seed_after);
        // Rotation is member-scoped on bound devices (S1a-4): the
        // rotated identity lands beside the member row.
        let rotated_path =
            match crate::vault::members::member_id_for_device(dir2.path(), h3.device_id) {
                Some(m)
                    if dir2
                        .path()
                        .join(crate::vault::members::MEMBERS_DIR)
                        .join(m.to_string())
                        .join("identity.enc")
                        .exists() =>
                {
                    dir2.path()
                        .join(crate::vault::members::MEMBERS_DIR)
                        .join(m.to_string())
                        .join("identity.enc")
                }
                _ => dir2.path().join("meta/identity.enc"),
            };
        let sealed3 = std::fs::read(&rotated_path).unwrap();
        let wrap3: [u8; 32] = mock.secret(&key2).try_into().unwrap();
        let reopened3 = crate::vault::identity::open_identity(&wrap3, &sealed3).unwrap();
        assert_eq!(
            reopened3.seed(),
            seed_after,
            "keystore key opens the rotated identity"
        );
    }

    /// BL0126 review round 2: the migration gate is the multi-device
    /// safety valve — a vault with two enrolled devices must keep its
    /// passphrase-sealed identity, because a second device has no
    /// keystore entry and could not open a flipped meta.
    #[serial]
    #[test]
    fn migration_skips_multi_device_vaults() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        enroll_second_device(&mut handle, dir.path(), &password);
        // Persist the registry the way a real sync cycle would, so the
        // reopened vault sees two devices.
        let reg_json = handle
            .device_manager
            .registry
            .to_deterministic_json()
            .unwrap();
        std::fs::write(dir.path().join("meta/devices.json"), reg_json).unwrap();
        handle.lock();
        drop(handle);

        let meta = identity_meta(dir.path());
        assert_eq!(meta["mode"].as_str(), Some("passphrase"));
        let key = meta["keystore_key"].as_str().unwrap().to_string();

        struct RestoreKeystore;
        impl Drop for RestoreKeystore {
            fn drop(&mut self) {
                crate::vault::creation::clear_global_keystore();
            }
        }
        let _guard = RestoreKeystore;
        let mock = std::sync::Arc::new(TestKeystore::default());
        mock.allow(&key);
        crate::vault::creation::set_global_keystore(
            mock.clone() as std::sync::Arc<dyn crate::vault::creation::SecureKeystore>
        );

        let mut h2 = VaultHandle::open(dir.path()).unwrap();
        h2.unlock(&password).unwrap();
        assert_eq!(
            identity_meta(dir.path())["mode"].as_str(),
            Some("passphrase")
        );
        assert!(h2.identity().is_some(), "passphrase identity still loads");
        assert!(
            !dir.path().join("meta/identity-local.enc").exists(),
            "no migration, no fallback copy"
        );
    }

    /// P1a: the identity sealing key is NEVER the vault KEK. The sealed
    /// identity does not open under the unlock-derived devkey seal subkey
    /// (the KEK-derived seal that device-privkey.json uses), proving seal
    /// independence.
    #[test]
    fn identity_seal_is_independent_of_kek_seal() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let kek_seal = handle
            .devkey_seal()
            .expect("unlocked handle must expose the devkey seal");
        let sealed = std::fs::read(dir.path().join("meta/identity.enc")).unwrap();
        assert!(
            crate::vault::identity::open_identity(&kek_seal, &sealed).is_err(),
            "identity must not be decryptable with the KEK-derived devkey seal"
        );
    }

    /// P5c/P4: a blocked per-fact path makes save_folders fail — and the
    /// failure PROPAGATES to every caller (P4 never swallows metadata save
    /// errors).
    #[test]
    fn save_folders_blocked_path_fails() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let folder_id = handle.ciphers_mut().create_folder("changed").unwrap();

        // Make the folder's per-fact FILE path a directory: any save that
        // must rewrite it fails (atomic rename onto a directory), and the
        // failure PROPAGATES out of save_folders (P4: never silently strand
        // an artifact at the old epoch).
        let folder_file = dir
            .path()
            .join("meta/folders")
            .join(format!("{folder_id}.enc"));
        std::fs::remove_file(&folder_file).unwrap();
        std::fs::create_dir_all(&folder_file).unwrap();

        let changed = crate::vault::manifest::Folder {
            id: folder_id,
            name: "changed-v2".into(),
            parent_id: None,
            icon: None,
        };
        let err = handle.ciphers().save_folders(&[changed]).unwrap_err();
        assert!(
            err.to_string().to_lowercase().contains("directory"),
            "expected the blocked-path save failure, got: {err}"
        );
    }

    /// P4: a pre-swap metadata READ failure aborts the rotation BEFORE the
    /// point of no return, with the .rotation-pending marker left on disk
    /// (the armed RotationGuard keeps it — an incomplete rotation must never
    /// look complete).
    #[test]
    fn rotation_propagates_metadata_failure() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let folder_id = handle.ciphers_mut().create_folder("doomed").unwrap();

        // Corrupt the folder's per-fact file: the pre-swap list_folders()
        // read propagates the decrypt failure, aborting the rotation before
        // the keywrap swap. (get_settings is error-tolerant by design, so
        // settings corruption would NOT abort — folders do.)
        let folder_file = dir
            .path()
            .join("meta/folders")
            .join(format!("{folder_id}.enc"));
        std::fs::write(&folder_file, b"not-a-valid-envelope").unwrap();

        let err = handle.keys_mut().rotate_root_key().unwrap_err();
        assert!(
            dir.path().join("meta/.rotation-pending").exists(),
            "aborted rotation must leave the pending marker"
        );
        assert!(!err.to_string().is_empty());
    }

    /// P5c: folders and tags live as per-fact encrypted files. Two commits
    /// touching different folders must not churn unrelated files (the
    /// multi-writer conflict pattern P5 kills), and legacy layouts stay
    /// readable.
    #[test]
    fn folders_tags_per_fact_layout_and_churn_skip() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Three folders -> three per-fact files, no legacy envelope.
        let f1 = handle.ciphers_mut().create_folder("alpha").unwrap();
        let _f2 = handle.ciphers_mut().create_folder("beta").unwrap();
        let _f3 = handle.ciphers_mut().create_folder("gamma").unwrap();
        let fdir = dir.path().join("meta/folders");
        assert_eq!(std::fs::read_dir(&fdir).unwrap().count(), 3);
        assert!(!dir.path().join("meta/folders.enc").exists());

        handle
            .ciphers_mut()
            .rename_folder(f1, "alpha-renamed")
            .unwrap();

        let names: Vec<String> = handle
            .ciphers()
            .list_folders()
            .unwrap()
            .into_iter()
            .map(|f| f.name)
            .collect();
        assert!(names.contains(&"alpha-renamed".to_string()));

        // Tags: per-fact files under meta/tags, pruned when the tag goes
        // away via rebuild.
        handle.ciphers_mut().create_tag("solo").unwrap();
        let tdir = dir.path().join("meta/tags");
        assert_eq!(std::fs::read_dir(&tdir).unwrap().count(), 1);
        assert!(!dir.path().join("meta/tags.enc").exists());

        // rebuild_tag_index derives tags from ciphers; "solo" is on none, so
        // it prunes the per-fact file.
        handle.ciphers().rebuild_tag_index().unwrap();
        assert_eq!(std::fs::read_dir(&tdir).unwrap().count(), 0);
        assert!(handle.ciphers().list_tags().unwrap().is_empty());
    }

    /// P5a/P5c: folders and tags dirs are local-tracked state that must be
    /// committed (other devices need folder/tag lists), and the churn-skip
    /// must keep unrelated per-fact files byte-identical across commits.
    #[test]
    fn folder_rename_touches_only_its_own_file() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let f1 = handle.ciphers_mut().create_folder("one").unwrap();
        let f2 = handle.ciphers_mut().create_folder("two").unwrap();

        let fdir = dir.path().join("meta/folders");
        let file_for = |id: uuid::Uuid| fdir.join(format!("{id}.enc"));
        let f2_before = std::fs::read(file_for(f2)).unwrap();

        handle
            .ciphers_mut()
            .rename_folder(f1, "one-renamed")
            .unwrap();

        // f2's file is byte-identical (skip-if-unchanged), f1's changed.
        assert_eq!(
            std::fs::read(file_for(f2)).unwrap(),
            f2_before,
            "untouched folder file must be byte-identical"
        );
        let one_meta: crate::vault::manifest::Folder = serde_json::from_slice(&{
            let key = crate::crypto::hkdf_derive::derive_folders_key(
                &handle_root_key_for_test(&handle).try_into().unwrap(),
            )
            .unwrap();
            let envelope =
                crate::vault::envelope::deserialize(&std::fs::read(file_for(f1)).unwrap()).unwrap();
            crate::crypto::aead::decrypt(&key, &envelope).unwrap()
        })
        .unwrap();
        assert_eq!(one_meta.name, "one-renamed");
    }

    /// Helper for tests: read the current root key bytes from an unlocked
    /// handle.
    fn handle_root_key_for_test(handle: &VaultHandle) -> Vec<u8> {
        match &handle.state {
            VaultState::Unlocked(u) => u.root().expect("root in test").as_bytes().to_vec(),
            VaultState::Locked => panic!("test handle must be unlocked"),
        }
    }

    #[test]
    fn unlock_with_kek_roundtrip() {
        // unlock_with_kek must produce the same unlocked state as the
        // full master-password unlock (same KEK -> same root/session keys).
        // This is the contract the session-PIN path relies on.
        let (dir, password) = create_test_vault();

        // Derive the KEK the same way the daemon does for PIN escrow.
        let probe = VaultHandle::open(dir.path()).unwrap();
        let kek = crate::crypto::kdf::derive_kek(&password, &probe.kdf_params).unwrap();

        let mut handle = VaultHandle::open(dir.path()).unwrap();
        assert!(!handle.is_unlocked());
        handle.unlock_with_kek(&kek).expect("correct KEK unlocks");
        assert!(handle.is_unlocked(), "unlock_with_kek sets Unlocked state");
    }

    #[test]
    fn unlock_with_kek_wrong_kek_fails() {
        // A wrong KEK must fail closed (canary mismatch) without panicking.
        // The PIN path's rate limiter handles attempt accounting.
        let (dir, _password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        let wrong_kek = [0u8; 32];
        assert!(handle.unlock_with_kek(&wrong_kek).is_err());
        assert!(!handle.is_unlocked());
    }

    #[test]
    fn sweep_carries_newer_schema_entry_to_new_ck() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Fabricate a collection entry a newer client wrote: sealed under a
        // key derived from the outgoing CK, schema past this build.
        let cipher_id = Uuid::new_v4();
        let dir_salt: [u8; 32] = std::array::from_fn(|i| i as u8);
        let hex_dir = dir_salt
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let entry_dir = dir.path().join("ciphers").join(&hex_dir);
        std::fs::create_dir_all(&entry_dir).unwrap();
        let old_ck = Zeroizing::new([0xA5u8; 32]);
        let new_ck = Zeroizing::new([0x5Au8; 32]);
        let old_item =
            crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(&old_ck, cipher_id, 1);
        let json = format!(
            r#"{{"name":"future","created_at":1,"updated_at":1,"schema":{}}}"#,
            crate::types::ITEM_SCHEMA_VERSION + 1
        );
        let sealed = crate::vault::cipher::encrypt_cipher_raw(
            handle.vault_id,
            cipher_id,
            json.as_bytes(),
            &old_item,
            1,
            1,
            None,
        )
        .unwrap();
        let entry_path = entry_dir.join(format!("{cipher_id}.enc"));
        std::fs::write(&entry_path, sealed.envelope_bytes).unwrap();

        let rot = crate::vault::collections::SweptRotation {
            collection_id: Uuid::new_v4(),
            old_ck,
            new_ck: new_ck.clone(),
            dir: Some(hex_dir),
            failed_groups: vec![],
        };
        handle.spaces().reencrypt_after_sweep(&rot).unwrap();

        // The entry must now open under the NEW CK's item key, with the
        // newer schema intact: the sweep must carry it, not destroy it.
        let bytes = std::fs::read(&entry_path).unwrap();
        let file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: bytes,
        };
        let new_item =
            crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(&new_ck, cipher_id, 1);
        let opened =
            crate::vault::cipher::decrypt_cipher_raw(handle.vault_id, cipher_id, &file, &new_item)
                .unwrap();
        assert_eq!(
            cipher::stored_item_schema(&opened).unwrap(),
            crate::types::ITEM_SCHEMA_VERSION + 1
        );
    }

    #[test]
    fn legacy_params_without_stored_id_still_derive_from_salt() {
        // Pre-field vaults have no stored vault id: the salt-derived id
        // must keep working (and stay salt-unique) or old vaults re-key.
        let mut a = crate::types::KdfParams::from_profile(crate::types::KdfProfile::DesktopStd);
        a.salt = vec![1u8; 32];
        let mut b = a.clone();
        b.salt = vec![2u8; 32];
        let id_a1 = VaultHandle::resolve_vault_id(&a);
        let id_a2 = VaultHandle::resolve_vault_id(&a);
        assert_eq!(id_a1, id_a2);
        assert_ne!(id_a1, VaultHandle::resolve_vault_id(&b));
    }

    #[test]
    fn identity_meta_writer_reader_contract_pins() {
        // Mirrors creation.rs's identity-meta writer keys exactly: if the
        // writer renames a key or the reader drifts (the parallelism=1
        // bug class), this pin goes red.
        let meta = serde_json::json!({
            "mode": "passphrase",
            "kdf": "argon2id",
            "salt_hex": "aabb",
            "memory_kib": 65536,
            "time_cost": 3,
            "parallelism": 1,
        });
        let params = VaultHandle::identity_passphrase_params(&meta).unwrap();
        assert_eq!(params.memory_kib, 65536);
        assert_eq!(params.time_cost, 3);
        // The contract pins parallelism to 1 regardless of the profile's
        // lanes: the writer never derives with profile parallelism here.
        assert_eq!(params.parallelism, 1);
        assert_eq!(params.salt, vec![0xaa, 0xbb]);
        assert_eq!(params.kdf, crate::types::KdfKind::Argon2id);
        // Unknown algorithm refuses instead of deriving.
        let foreign = serde_json::json!({ "kdf": "scrypt", "salt_hex": "aabb", "memory_kib": 65536, "time_cost": 3, "parallelism": 1 });
        assert!(VaultHandle::identity_passphrase_params(&foreign).is_none());
        // A pre-field row (no kdf) still reconstructs.
        let legacy = serde_json::json!({ "salt_hex": "aabb", "memory_kib": 65536, "time_cost": 3, "parallelism": 1 });
        assert!(VaultHandle::identity_passphrase_params(&legacy).is_some());
    }

    #[test]
    fn vault_id_survives_salt_rotation() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // The stored params must name the vault: a future salt rotation
        // keeps the id, because every AAD in the vault binds it.
        let id_before = handle.vault_id;
        let json = std::fs::read_to_string(dir.path().join("meta/kdf-params.json")).unwrap();
        let mut params: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            params["vault_id"].as_str(),
            Some(id_before.to_string().as_str()),
            "kdf-params.json must carry the vault id"
        );
        // Rotate the salt by hand, keeping the stored id.
        params["salt"] = serde_json::Value::String("ff".repeat(32));
        std::fs::write(
            dir.path().join("meta/kdf-params.json"),
            serde_json::to_string(&params).unwrap(),
        )
        .unwrap();
        let id_after = VaultHandle::vault_id_for_path(dir.path()).unwrap();
        assert_eq!(id_after, id_before, "vault id must not follow the salt");
    }

    /// Root bypasses file permission bits, so any test whose premise is
    /// "a chmod-denied write fails" is false under a root-run suite.
    #[cfg(unix)]
    fn running_as_root() -> bool {
        let euid = unsafe { libc::geteuid() };
        euid == 0
    }

    // Relies on unix directory mode bits for the write-denial premise.
    #[cfg(unix)]
    #[test]
    fn delete_tag_propagates_non_schema_errors() {
        if running_as_root() {
            eprintln!(
                "skipping: root ignores write permissions, so the chmod-denial premise is false"
            );
            return;
        }
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["oldtag".into()],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();
        // Same write-error contract as rename_tag: the delete must
        // surface the failure, not count the entry as removed.
        let p = handle.ciphers().cipher_file_path(id).unwrap();
        let dir = p.parent().unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir).unwrap().permissions();
        perms.set_mode(0o500);
        std::fs::set_permissions(dir, perms).unwrap();
        let res = handle.ciphers_mut().delete_tag("oldtag");
        let mut perms = std::fs::metadata(dir).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(dir, perms).unwrap();
        assert!(res.is_err(), "write error must propagate, got {res:?}");
    }

    // Relies on unix directory mode bits for the write-denial premise.
    #[cfg(unix)]
    #[test]
    fn rename_tag_propagates_non_schema_errors() {
        if running_as_root() {
            eprintln!(
                "skipping: root ignores write permissions, so the chmod-denial premise is false"
            );
            return;
        }
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["oldtag".into()],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();
        // Reads keep working (the index lists the entry, get_cipher
        // decrypts it) but the update's write must fail: a write error
        // has to surface, not count the entry as renamed.
        let p = handle.ciphers().cipher_file_path(id).unwrap();
        let dir = p.parent().unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(dir).unwrap().permissions();
        perms.set_mode(0o500);
        std::fs::set_permissions(dir, perms).unwrap();
        let res = handle.ciphers_mut().rename_tag("oldtag", "newtag");
        let mut perms = std::fs::metadata(dir).unwrap().permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(dir, perms).unwrap();
        assert!(res.is_err(), "write error must propagate, got {res:?}");
    }

    #[test]
    fn unmapped_collection_dir_counts_as_unreadable() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        // A stray .enc file in an unmapped ciphers subdirectory: the disk
        // scan sees the id, but no dir map entry resolves its path.
        let stray = uuid::Uuid::new_v4();
        let unknown_dir = dir.path().join("ciphers/dead00beefdead00beefdead00beef00");
        std::fs::create_dir_all(&unknown_dir).unwrap();
        std::fs::write(unknown_dir.join(format!("{stray}.enc")), b"x").unwrap();
        let (metas, skipped) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .unwrap();
        assert_eq!(metas.len(), 0);
        assert_eq!(skipped, 1, "unmapped dir entry must count as unreadable");
        // The index must not permanently diverge from disk on it.
        let (_, skipped) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .unwrap();
        assert_eq!(skipped, 1);
    }

    #[test]
    fn list_reports_unreadable_count() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@example.com".into()),
                password: None,
                uris: vec![],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let ok_id = handle.ciphers_mut().add_cipher(&input).unwrap();
        let bad_id = handle.ciphers_mut().add_cipher(&input).unwrap();
        assert_ne!(ok_id, bad_id);

        // Damage one envelope and drop the index so the list takes the
        // scan path and hits the skip.
        let bad_path = handle.ciphers().cipher_file_path(bad_id).unwrap();
        std::fs::write(&bad_path, b"not-an-envelope").unwrap();
        for entry in std::fs::read_dir(dir.path().join("meta"))
            .unwrap()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("index") {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }

        let (metas, skipped) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .unwrap();
        assert_eq!(metas.len(), 1, "damaged entry must not render");
        assert_eq!(skipped, 1, "damaged entry must be counted");

        // The skip persists into the rebuilt index: the fast path must
        // report the same count without rescanning.
        let (metas, skipped) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn update_refuses_item_from_newer_schema() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@example.com".into()),
                password: Some("s3cret!".into()),
                uris: vec![],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Simulate a newer client having written the item: bump the stored
        // schema past what this build knows.
        let file_path = handle.ciphers().cipher_file_path(cipher_id).unwrap();
        let bytes = std::fs::read(&file_path).unwrap();
        let file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: bytes,
        };
        let envelope = crate::vault::envelope::deserialize(&file.envelope_bytes).unwrap();
        let unlocked = match &handle.state {
            VaultState::Unlocked(u) => u,
            _ => panic!("vault should be unlocked"),
        };
        let item_key = handle
            .ciphers()
            .resolve_item_key(unlocked, &file_path, cipher_id, envelope.header.key_epoch)
            .unwrap();
        let json =
            crate::vault::cipher::decrypt_cipher_raw(handle.vault_id, cipher_id, &file, &item_key)
                .unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        v["schema"] = serde_json::json!(crate::types::ITEM_SCHEMA_VERSION + 1);
        let sealed = crate::vault::cipher::encrypt_cipher_raw(
            handle.vault_id,
            cipher_id,
            &serde_json::to_vec(&v).unwrap(),
            &item_key,
            envelope.header.key_epoch,
            envelope.header.update_seq,
            envelope.header.tier,
        )
        .unwrap();
        std::fs::write(&file_path, sealed.envelope_bytes).unwrap();

        // The edit must fail loudly instead of silently stripping the
        // newer client's fields on re-encrypt.
        let err = handle
            .ciphers_mut()
            .update_cipher(cipher_id, &input)
            .unwrap_err();
        assert!(
            matches!(err, BaluardError::Vault(VaultError::ItemSchemaTooNew(_))),
            "expected ItemSchemaTooNew, got: {err}"
        );
    }

    #[test]
    fn add_and_decrypt_cipher() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@example.com".into()),
                password: Some("s3cret!".into()),
                uris: vec![crate::types::LoginUri::new("https://github.com".into())],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };

        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Re-open and unlock to verify persistence
        let mut handle2 = VaultHandle::open(dir.path()).unwrap();
        handle2.unlock(&password).unwrap();

        let result = handle2.ciphers().get_cipher(cipher_id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "GitHub");
                match &c.kind {
                    crate::types::CipherKind::Login(data) => {
                        assert_eq!(data.username.as_deref(), Some("user@example.com"));
                        assert_eq!(data.password.as_deref(), Some("s3cret!"));
                    }
                    _ => panic!("expected Login kind"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted cipher"),
        }
    }

    #[test]
    fn locked_vault_returns_metadata_only() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "Test".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: None,
                password: Some("pw".into()),
                uris: vec![],
                totp_uri: None,
                autofill_on_page_load: false,
                fido2_credentials: None,
                password_revision_date: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };

        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();
        handle.lock();

        let result = handle.ciphers().get_cipher(cipher_id).unwrap();
        match result {
            CipherRead::Locked(info) => {
                assert_eq!(info.id, cipher_id);
                assert_eq!(info.key_epoch, 1);
            }
            CipherRead::Decrypted(_) => panic!("expected locked metadata"),
        }
    }

    #[test]
    fn sweep_keeps_collection_entries_readable() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let cid = handle.spaces_mut().collection_create("Expiry").unwrap();
        let mk_input = |name: &str| CipherInput {
            name: name.into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::SecureNote,
            favorite: false,
            notes: Some("carry me".into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let live = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk_input("InSweep"), Some(cid))
            .unwrap();
        let trashed = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk_input("Trashed"), Some(cid))
            .unwrap();
        handle.ciphers().delete_cipher(trashed).unwrap();

        // Plant a past-dated member grant at the file level (time passage,
        // not mint-expired). The grantee's wrap pubkey is synthetic: the
        // sweep only needs the grant row to expire.
        let gone = Uuid::new_v4();
        let mut row = crate::vault::members::MemberFile {
            id: gone,
            display_name: "Gone".into(),
            role: crate::vault::members::MemberRole::Viewer,
            trust: crate::vault::members::TrustLevel::Channel,
            ..serde_default_member_row()
        };
        row.identity_signing_pubkey = Some(hex::encode([9u8; 32]));
        crate::vault::members::write_member(dir.path(), &row).unwrap();
        {
            let sgk = handle.unlocked().sgk().unwrap().clone();
            let (mut seeded, _) =
                crate::vault::collections::open_collection(dir.path(), &sgk, &cid).unwrap();
            seeded
                .grants
                .push(crate::vault::collections::CollectionGrant {
                    target: crate::vault::collections::GrantTarget::Member { id: gone },
                    access: crate::vault::collections::CollectionAccess::Read,
                    expires_at: Some(1),
                });
            crate::vault::collections::save_collection(dir.path(), &seeded).unwrap();
        }

        let removed = handle.spaces_mut().collections_sweep().unwrap();
        assert_eq!(removed.len(), 1);

        // Without the re-encryption pass both entries are sealed under
        // item keys derived from the dead CK and unreadable.
        match handle.ciphers().get_cipher(live).unwrap() {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "InSweep");
                assert_eq!(c.notes.as_deref(), Some("carry me"));
            }
            CipherRead::Locked(_) => panic!("expected decrypted entry after sweep"),
        }
        match handle.ciphers().get_cipher(trashed).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Trashed"),
            CipherRead::Locked(_) => panic!("expected decrypted trash after sweep"),
        }
    }

    fn serde_default_member_row() -> crate::vault::members::MemberFile {
        serde_json::from_str(
            r#"{"id":"00000000-0000-0000-0000-000000000000","display_name":"x","role":"viewer","trust":"channel"}"#,
        )
        .unwrap()
    }

    /// A marker row whose collection def no longer exists is stale, not
    /// stuck: the def cannot come back, so converge must discard the row
    /// instead of refusing every rotation forever.
    #[test]
    fn deleted_collection_pending_row_does_not_wedge() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let live = handle.spaces_mut().collection_create("Live").unwrap();
        let mk = |name: &str| CipherInput {
            name: name.into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::SecureNote,
            favorite: false,
            notes: Some(name.into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let entry = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk("L1"), Some(live))
            .unwrap();

        // Hand-plant a pending rotation whose collection was deleted after
        // the marker write (crash between marker and def deletion).
        let gone = Uuid::new_v4();
        crate::vault::collections::write_sweep_pending(
            dir.path(),
            &[crate::vault::collections::SweptRotation {
                collection_id: gone,
                old_ck: zeroize::Zeroizing::new([1u8; 32]),
                new_ck: zeroize::Zeroizing::new([2u8; 32]),
                dir: None,
                failed_groups: vec![],
            }],
        )
        .unwrap();

        // The stale row must not block a healthy rotation.
        assert!(
            handle
                .spaces_mut()
                .collection_rotate_key(live, None)
                .unwrap()
        );
        assert!(crate::vault::collections::read_sweep_pending(dir.path()).is_empty());
        match handle.ciphers().get_cipher(entry).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "L1"),
            CipherRead::Locked(_) => panic!("entry must stay readable"),
        }
    }

    /// A kept sweep marker is a promise: the old CK stays recoverable
    /// until its entries are carried. The next rotation rewrites the
    /// marker file, so an unconverged marker must BLOCK that rotation
    /// instead of silently destroying the old key.
    // Relies on unix directory mode bits for the write-denial premise.
    #[cfg(unix)]
    #[test]
    fn stuck_sweep_marker_blocks_later_rotation() {
        if running_as_root() {
            eprintln!(
                "skipping: root ignores write permissions, so the chmod-denial premise is false"
            );
            return;
        }
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let mk = |name: &str| CipherInput {
            name: name.into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::SecureNote,
            favorite: false,
            notes: Some(name.into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };

        let a = handle.spaces_mut().collection_create("Alpha").unwrap();
        let entry_a = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk("A1"), Some(a))
            .unwrap();
        let b = handle.spaces_mut().collection_create("Beta").unwrap();
        let entry_b = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk("B1"), Some(b))
            .unwrap();

        // Make Alpha's carry fail: the dir stays readable, writes are
        // denied, so the definition flips but the entry cannot re-key.
        let dir_a = handle
            .ciphers()
            .cipher_file_path(entry_a)
            .unwrap()
            .parent()
            .unwrap()
            .to_path_buf();
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = std::fs::metadata(&dir_a).unwrap().permissions().mode();
        let mut denied = std::fs::metadata(&dir_a).unwrap().permissions();
        denied.set_mode(0o500);
        std::fs::set_permissions(&dir_a, denied).unwrap();

        // First rotation on Alpha: carry fails, the marker must survive.
        assert!(handle.spaces_mut().collection_rotate_key(a, None).is_err());
        let pending = crate::vault::collections::read_sweep_pending(dir.path());
        assert_eq!(pending.len(), 1, "marker kept after failed carry");
        assert_eq!(pending[0].collection_id, a);

        // A rotation on Beta must REFUSE while Alpha's marker is stuck;
        // proceeding would overwrite the marker and destroy Alpha's old
        // CK with its entry still sealed under it.
        assert!(
            handle.spaces_mut().collection_rotate_key(b, None).is_err(),
            "rotation must refuse while a sweep marker is stuck"
        );
        let pending = crate::vault::collections::read_sweep_pending(dir.path());
        assert_eq!(
            pending.len(),
            1,
            "marker must not be overwritten by a refused rotation"
        );
        assert_eq!(pending[0].collection_id, a);

        // Heal the transient cause: the next rotation converges Alpha
        // first, then rotates Beta. Both collections end readable and the
        // marker is gone.
        let mut healed = std::fs::metadata(&dir_a).unwrap().permissions();
        healed.set_mode(orig_mode);
        std::fs::set_permissions(&dir_a, healed).unwrap();

        assert!(handle.spaces_mut().collection_rotate_key(b, None).unwrap());
        assert!(crate::vault::collections::read_sweep_pending(dir.path()).is_empty());
        match handle.ciphers().get_cipher(entry_a).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "A1"),
            CipherRead::Locked(_) => panic!("Alpha entry must stay readable"),
        }
        match handle.ciphers().get_cipher(entry_b).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "B1"),
            CipherRead::Locked(_) => panic!("Beta entry must be readable"),
        }
    }

    /// 2026-10-01 review: one corrupt entry must not abort a rotation
    /// mid-offboarding (after the tombstone there is no retry). The
    /// damaged file is skipped loudly; honest entries re-key normally.
    #[test]
    fn rotation_survives_a_corrupt_entry() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let cid = handle.spaces_mut().collection_create("Work").unwrap();
        let mk = |name: &str| CipherInput {
            name: name.into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::SecureNote,
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let good = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk("Good"), Some(cid))
            .unwrap();
        let bad = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk("Bad"), Some(cid))
            .unwrap();
        let bad_path = handle.ciphers().cipher_file_path(bad).unwrap();
        std::fs::write(&bad_path, b"garbage bytes").unwrap();

        handle.keys_mut().rotate_root_key().unwrap();

        match handle.ciphers().get_cipher(good).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Good"),
            CipherRead::Locked(_) => panic!("expected the honest entry readable"),
        }
        assert!(handle.ciphers().get_cipher(bad).is_err());
    }

    /// 2026-10-01 review: a removal on a flipped vault rotates the SMK;
    /// the member-visible meta must re-seal under the rotated key or the
    /// actor's next unlock reads empty folders/tags/profile.
    #[test]
    fn removal_on_flipped_vault_reseals_meta() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        handle.spaces_mut().space_prepare().unwrap();
        crate::vault::space::set_purpose(dir.path(), crate::vault::space::SpacePurpose::Org)
            .unwrap();
        handle.spaces_mut().space_flip().unwrap();
        let folder = handle.ciphers_mut().create_folder("Keep").unwrap();
        let gone = uuid::Uuid::new_v4();
        std::fs::create_dir_all(dir.path().join("meta/members")).unwrap();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: gone,
                display_name: "Gone".into(),
                email: None,
                role: crate::vault::members::MemberRole::Viewer,
                trust: crate::vault::members::TrustLevel::Channel,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();

        handle.spaces_mut().member_remove(&[gone]).unwrap();

        let folders = handle.ciphers().list_folders().unwrap();
        assert!(folders.iter().any(|f| f.id == folder));
        if let Err(e) = handle.get_settings() {
            panic!("get_settings failed: {e}");
        }
    }

    #[test]
    fn trash_entries_carry_origin_collection() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let cid = handle.spaces_mut().collection_create("Moves").unwrap();
        let scoped = handle
            .ciphers_mut()
            .add_cipher_in_collection(
                &CipherInput {
                    name: "Scoped".into(),
                    folder_id: None,
                    collection_id: None,
                    kind: crate::types::CipherKind::SecureNote,
                    favorite: false,
                    notes: None,
                    custom_fields: vec![],
                    created_at: None,
                    password_history: vec![],
                    attachments: vec![],
                    archived: false,
                    tags: vec![],
                    reprompt: false,
                },
                Some(cid),
            )
            .unwrap();
        let flat = handle
            .ciphers_mut()
            .add_cipher(&CipherInput {
                name: "Flat".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::SecureNote,
                favorite: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                tags: vec![],
                reprompt: false,
            })
            .unwrap();

        handle.ciphers().delete_cipher(scoped).unwrap();
        handle.ciphers().delete_cipher(flat).unwrap();

        let rows = handle.ciphers().list_trash_entries().unwrap();
        assert_eq!(rows.len(), 2);
        let scoped_row = rows.iter().find(|(id, _)| *id == scoped).unwrap();
        assert_eq!(scoped_row.1, Some(cid));
        let flat_row = rows.iter().find(|(id, _)| *id == flat).unwrap();
        assert_eq!(flat_row.1, None);

        // Same-domain restore keeps working off the same walk.
        handle.ciphers().restore_cipher(scoped).unwrap();
        let rows = handle.ciphers().list_trash_entries().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1, None);
    }

    #[test]
    fn unlock_fails_closed_without_password_canary() {
        let (dir, password) = create_test_vault();
        std::fs::remove_file(dir.path().join("meta/kek-canary.enc")).unwrap();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        let err = handle.unlock(&password).unwrap_err();
        assert!(
            err.to_string().contains("canary"),
            "expected a canary failure, got: {err}"
        );
    }

    #[test]
    fn change_password_fails_closed_without_password_canary() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        std::fs::remove_file(dir.path().join("meta/kek-canary.enc")).unwrap();
        assert!(
            handle
                .keys_mut()
                .change_master_password(&password, "new-password-123")
                .is_err()
        );
    }

    #[test]
    fn lock_normalization_leaves_trash_mtimes_alone() {
        let (dir, _password) = create_test_vault();
        let vault_path = dir.path().to_path_buf();
        std::fs::create_dir_all(vault_path.join("trash")).unwrap();
        let trashed = vault_path.join("trash/00000000-0000-0000-0000-00000000000x.enc");
        std::fs::write(&trashed, b"x").unwrap();
        let live = vault_path.join("ciphers/00000000-0000-0000-0000-00000000000y.enc");
        std::fs::write(&live, b"x").unwrap();

        let old = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
        for p in [&trashed, &live] {
            let f = std::fs::OpenOptions::new().write(true).open(p).unwrap();
            f.set_times(std::fs::FileTimes::new().set_modified(old))
                .unwrap();
        }

        VaultHandle::normalize_timestamps_bg(&vault_path, 2_000_000);

        let epoch = std::time::UNIX_EPOCH;
        let trash_mtime = std::fs::metadata(&trashed).unwrap().modified().unwrap();
        assert_eq!(
            trash_mtime,
            epoch + std::time::Duration::from_secs(1_000_000),
            "trash mtimes carry deletion time; normalizing them makes the next purge_old_trash wipe every trashed entry"
        );
        let cipher_mtime = std::fs::metadata(&live).unwrap().modified().unwrap();
        assert_eq!(
            cipher_mtime,
            epoch + std::time::Duration::from_secs(2_000_000)
        );
    }

    #[test]
    fn trash_soft_delete_restore_purge() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "Delete Me".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: None,
                password: Some("val".into()),
                uris: vec![],
                totp_uri: None,
                fido2_credentials: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };

        let id = handle.ciphers_mut().add_cipher(&input).unwrap();
        assert!(handle.ciphers().list_cipher_ids().unwrap().contains(&id));
        assert!(handle.ciphers().list_trash_ids().unwrap().is_empty());

        // Delete moves it to trash
        handle.ciphers().delete_cipher(id).unwrap();
        assert!(!handle.ciphers().list_cipher_ids().unwrap().contains(&id));
        assert!(handle.ciphers().list_trash_ids().unwrap().contains(&id));

        // Restore moves it back
        handle.ciphers().restore_cipher(id).unwrap();
        assert!(handle.ciphers().list_cipher_ids().unwrap().contains(&id));
        assert!(handle.ciphers().list_trash_ids().unwrap().is_empty());

        // Delete to trash again
        handle.ciphers().delete_cipher(id).unwrap();
        assert!(handle.ciphers().list_trash_ids().unwrap().contains(&id));

        // Purge (0 days removes it immediately)
        let count = handle.ciphers().purge_old_trash(0).unwrap();
        assert_eq!(count, 1);
        assert!(handle.ciphers().list_trash_ids().unwrap().is_empty());
    }

    fn login_cipher_input(name: &str) -> CipherInput {
        CipherInput {
            name: name.into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: None,
                password: Some("val".into()),
                uris: vec![],
                totp_uri: None,
                fido2_credentials: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                favicon: None,
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        }
    }

    #[test]
    fn verify_recovery_phrase_accepts_only_the_vault_phrase() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let phrase = handle.keys_mut().rotate_recovery_phrase(&password).unwrap();

        crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &phrase).unwrap();

        let wrong = crate::recovery::RecoveryPhrase::generate()
            .unwrap()
            .phrase();
        let err =
            crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &wrong).unwrap_err();
        assert!(err.to_string().contains("does not match this vault"));

        // A valid 12-word mnemonic is a shape error, not a mismatch.
        let mut ent = [0u8; 16];

        getrandom::fill(&mut ent).expect("os entropy");
        let twelve = bip39::Mnemonic::from_entropy(&ent).unwrap().to_string();
        let err =
            crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &twelve).unwrap_err();
        assert!(err.to_string().contains("invalid recovery phrase"));
    }

    #[test]
    fn verify_recovery_phrase_reports_stale_escrow_after_root_rotation() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let phrase = handle.keys_mut().rotate_recovery_phrase(&password).unwrap();

        // Downgrade to the legacy escrow shape (no pubkey field): rotate-root
        // then skips the re-wrap, leaving the phrase wrapped to the OLD root.
        let escrow = dir.path().join("meta/recovery.json");
        let mut json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&escrow).unwrap()).unwrap();
        json.as_object_mut()
            .unwrap()
            .remove("recovery_x25519_pubkey");
        std::fs::write(&escrow, serde_json::to_string_pretty(&json).unwrap()).unwrap();

        handle.keys_mut().rotate_root_key().unwrap();

        let err =
            crate::vault::recovery_kit::verify_recovery_phrase(dir.path(), &phrase).unwrap_err();
        assert!(err.to_string().contains("stale"));
    }

    #[test]
    fn empty_entries_wipes_entries_folders_tags_and_keeps_meta() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let a = handle
            .ciphers_mut()
            .add_cipher(&login_cipher_input("A"))
            .unwrap();
        handle
            .ciphers_mut()
            .add_cipher(&login_cipher_input("B"))
            .unwrap();
        let c = handle
            .ciphers_mut()
            .add_cipher(&login_cipher_input("C"))
            .unwrap();
        handle.ciphers_mut().archive_cipher(c).unwrap();
        let d = handle
            .ciphers_mut()
            .add_cipher(&login_cipher_input("D"))
            .unwrap();
        handle.ciphers().delete_cipher(d).unwrap(); // pre-existing trash

        handle
            .ciphers()
            .save_folders(&[crate::vault::manifest::Folder {
                id: uuid::Uuid::new_v4(),
                name: "Work".into(),
                parent_id: None,
                icon: None,
            }])
            .unwrap();
        handle
            .ciphers()
            .save_tags_enc(&crate::vault::manifest::TagIndex {
                tags: vec!["work".into()],
                updated_at: 0,
            })
            .unwrap();

        let attach_dir = dir.path().join("entries").join(a.to_string());
        std::fs::create_dir_all(&attach_dir).unwrap();
        std::fs::write(attach_dir.join("blob.bin"), b"x").unwrap();

        let report = handle.ciphers().empty_entries().unwrap();
        assert_eq!(report.entries, 4);
        assert_eq!(report.folders, 1);
        assert_eq!(report.tags, 1);

        assert!(handle.ciphers().list_cipher_ids().unwrap().is_empty());
        assert!(handle.ciphers().list_trash_ids().unwrap().is_empty());
        assert!(handle.ciphers().list_folders().unwrap().is_empty());
        assert!(handle.ciphers().list_tags().unwrap().is_empty());
        assert!(!attach_dir.exists());

        // Semantic meta survives.
        assert!(handle.get_settings().is_ok());
        // No stale checkpoints: pre-existing trash must not linger in
        // the manifest, or every future open reports rollback warnings.
        let manifest = crate::integrity::IntegrityManifest::load(dir.path()).unwrap();
        assert!(manifest.checkpoints.is_empty());
    }

    #[test]
    fn empty_entries_refuses_flipped_space() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        std::fs::write(
            dir.path().join("meta/space-shape.json"),
            serde_json::json!({"mode": "team", "flipped_at": 0, "flipped_epoch": 0}).to_string(),
        )
        .unwrap();
        let err = handle.ciphers().empty_entries().unwrap_err();
        assert!(err.to_string().contains("personal"));
    }

    #[test]
    fn empty_entries_works_on_legacy_vault_without_member_directory() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        handle
            .ciphers_mut()
            .add_cipher(&login_cipher_input("A"))
            .unwrap();
        std::fs::remove_dir_all(dir.path().join("meta/members")).unwrap();

        let report = handle.ciphers().empty_entries().unwrap();
        assert_eq!(report.entries, 1);
        assert!(handle.ciphers().list_cipher_ids().unwrap().is_empty());
    }

    #[test]
    fn list_cipher_meta_returns_type_and_favorite() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Add a login
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@gh.com".into()),
                password: Some("s3cret".into()),
                uris: vec![],
                fido2_credentials: None,
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                favicon: None,
            }),
            favorite: true,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        handle.ciphers_mut().add_cipher(&input).unwrap();

        // Add a card
        let card_input = CipherInput {
            name: "Visa".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Card(crate::types::CardData {
                brand: Some("Visa".into()),
                cardholder_name: Default::default(),
                number: Default::default(),
                exp_month: Default::default(),
                exp_year: Default::default(),
                code: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        handle.ciphers_mut().add_cipher(&card_input).unwrap();

        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 2);

        let login_meta = metas.iter().find(|m| m.name == "GitHub").unwrap();
        assert_eq!(login_meta.cipher_type, crate::types::CipherType::Login);
        assert!(login_meta.favorite);
        assert_eq!(login_meta.username.as_deref(), Some("user@gh.com"));

        let card_meta = metas.iter().find(|m| m.name == "Visa").unwrap();
        assert_eq!(card_meta.cipher_type, crate::types::CipherType::Card);
        assert!(!card_meta.favorite);
        assert!(card_meta.username.is_none());
    }

    #[test]
    fn update_cipher_preserves_passkeys_and_history() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let mut login = crate::types::LoginData {
            username: Some("alex@example.com".into()),
            password: Some("correct horse".into()),
            uris: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            favicon: Default::default(),
            fido2_credentials: Default::default(),
        };
        let mut passkey = crate::types::PasskeyData::default();
        passkey.credential_id = "cred-1".into();
        passkey.key_type = "public-key".into();
        passkey.key_algorithm = "ES256".into();
        passkey.key_curve = "P-256".into();
        passkey.key_value = "AA".into();
        passkey.rp_id = "bank.example".into();
        passkey.aaguid = uuid::Uuid::nil();
        passkey.private_key = Some(vec![1, 2, 3, 4]);
        login.fido2_credentials = Some(vec![passkey]);
        let input = CipherInput {
            name: "Bank".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(login),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Seed one history entry through a real password change.
        let mut renamed = input.clone();
        renamed.name = "Bank Renamed".into();
        if let crate::types::CipherKind::Login(ref mut d) = renamed.kind {
            d.password = Some("battery staple".into());
        }
        handle.ciphers_mut().update_cipher(id, &renamed).unwrap();
        let after_change = match handle.ciphers().get_cipher(id).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("cipher missing"),
        };
        assert_eq!(after_change.password_history.len(), 1);

        // An update that omits fido2_credentials and sends empty history
        // must not destroy either: both are core-managed state.
        let mut touch = renamed.clone();
        touch.name = "Bank Final".into();
        if let crate::types::CipherKind::Login(ref mut d) = touch.kind {
            d.fido2_credentials = None;
            d.password = Some("battery staple".into());
        }
        touch.password_history = vec![];
        handle.ciphers_mut().update_cipher(id, &touch).unwrap();

        let final_cipher = match handle.ciphers().get_cipher(id).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("cipher missing"),
        };
        assert_eq!(final_cipher.name, "Bank Final");
        let creds = match &final_cipher.kind {
            crate::types::CipherKind::Login(d) => d.fido2_credentials.as_ref().unwrap(),
            _ => panic!("kind changed"),
        };
        assert_eq!(creds.len(), 1);
        assert_eq!(creds[0].credential_id, "cred-1");
        assert_eq!(creds[0].private_key.as_deref(), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(final_cipher.password_history.len(), 1);

        // An explicit empty list still deletes passkeys (caller intent).
        let mut wipe = touch.clone();
        if let crate::types::CipherKind::Login(ref mut d) = wipe.kind {
            d.fido2_credentials = Some(vec![]);
        }
        handle.ciphers_mut().update_cipher(id, &wipe).unwrap();
        let wiped = match handle.ciphers().get_cipher(id).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("cipher missing"),
        };
        match &wiped.kind {
            crate::types::CipherKind::Login(d) => {
                assert!(d.fido2_credentials.as_ref().unwrap().is_empty());
            }
            _ => panic!("kind changed"),
        }
    }

    #[test]
    fn update_cipher_changes_name() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "Old Name".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        let updated = CipherInput {
            name: "New Name".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: true,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        handle.ciphers_mut().update_cipher(id, &updated).unwrap();

        // Re-read to verify
        let result = handle.ciphers().get_cipher(id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "New Name");
                assert!(c.favorite);
                assert_eq!(c.update_seq, 2);
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn password_change_appends_history() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@gh.com".into()),
                password: Some("old-pass-1".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Change password 3 times
        for pw in ["old-pass-2", "old-pass-3", "new-pass"] {
            let updated = CipherInput {
                name: "GitHub".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData {
                    username: Some("user@gh.com".into()),
                    password: Some(pw.into()),
                    uris: Default::default(),
                    totp_uri: Default::default(),
                    autofill_on_page_load: Default::default(),
                    password_revision_date: Default::default(),
                    favicon: Default::default(),
                    fido2_credentials: Default::default(),
                }),
                favorite: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                tags: vec![],
                reprompt: false,
            };
            handle.ciphers_mut().update_cipher(id, &updated).unwrap();
        }

        let result = handle.ciphers().get_cipher(id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.password_history.len(), 3);
                assert_eq!(c.password_history[0].password, "old-pass-1");
                assert_eq!(c.password_history[1].password, "old-pass-2");
                assert_eq!(c.password_history[2].password, "old-pass-3");
                // Ascending timestamps
                assert!(
                    c.password_history[0].last_used_date <= c.password_history[1].last_used_date
                );
                assert!(
                    c.password_history[1].last_used_date <= c.password_history[2].last_used_date
                );
                // Current password is the new one
                match &c.kind {
                    crate::types::CipherKind::Login(data) => {
                        assert_eq!(data.password.as_deref(), Some("new-pass"));
                        // password_revision_date must be set after change
                        assert!(data.password_revision_date.is_some());
                    }
                    _ => panic!("expected login"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn clone_has_empty_history_and_different_id() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Create entry with some password history
        let input = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user".into()),
                password: Some("pass1".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: true,
            notes: Some("notes".into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Change password to create history
        let updated = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user".into()),
                password: Some("pass2".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: true,
            notes: Some("notes".into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        handle.ciphers_mut().update_cipher(id, &updated).unwrap();

        // Clone
        let cloned_id = handle.ciphers_mut().clone_cipher(id).unwrap();
        assert_ne!(cloned_id, id, "clone must have different UUID");

        // Verify clone
        let result = handle.ciphers().get_cipher(cloned_id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "GitHub");
                assert!(c.favorite);
                assert!(
                    c.password_history.is_empty(),
                    "clone must have empty history"
                );
                match &c.kind {
                    crate::types::CipherKind::Login(data) => {
                        assert_eq!(data.password.as_deref(), Some("pass2"));
                    }
                    _ => panic!("expected login"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Verify original still has history
        let original = handle.ciphers().get_cipher(id).unwrap();
        match original {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.password_history.len(), 1);
                assert_eq!(c.password_history[0].password, "pass1");
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn password_history_capped_at_ten() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "Test".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                password: Some("pw0".into()),
                username: Default::default(),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Change password 15 times
        for i in 1..=15 {
            let updated = CipherInput {
                name: "Test".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData {
                    password: Some(format!("pw{i}")),
                    username: Default::default(),
                    uris: Default::default(),
                    totp_uri: Default::default(),
                    autofill_on_page_load: Default::default(),
                    password_revision_date: Default::default(),
                    favicon: Default::default(),
                    fido2_credentials: Default::default(),
                }),
                favorite: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                tags: vec![],
                reprompt: false,
            };
            handle.ciphers_mut().update_cipher(id, &updated).unwrap();
        }

        let result = handle.ciphers().get_cipher(id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.password_history.len(), 10, "history must be capped at 10");
                // Oldest entries evicted: should have pw5..pw14 (10 most recent)
                assert_eq!(c.password_history[0].password, "pw5");
                assert_eq!(c.password_history[9].password, "pw14");
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn folder_create_list_rename_delete() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Initially empty
        let folders = handle.ciphers().list_folders().unwrap();
        assert!(folders.is_empty());

        // Create
        let id1 = handle.ciphers_mut().create_folder("Work").unwrap();
        let id2 = handle.ciphers_mut().create_folder("Personal").unwrap();
        assert_ne!(id1, id2);

        // List
        let folders = handle.ciphers().list_folders().unwrap();
        assert_eq!(folders.len(), 2);
        let names: Vec<&str> = folders.iter().map(|f| f.name.as_str()).collect();
        assert!(names.contains(&"Work"));
        assert!(names.contains(&"Personal"));

        // Rename
        handle
            .ciphers_mut()
            .rename_folder(id1, "Work - Renamed")
            .unwrap();
        let folders = handle.ciphers().list_folders().unwrap();
        let renamed = folders.iter().find(|f| f.id == id1).unwrap();
        assert_eq!(renamed.name, "Work - Renamed");

        // Delete
        handle.ciphers_mut().delete_folder(id2).unwrap();
        let folders = handle.ciphers().list_folders().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].id, id1);

        // Delete non-existent
        let result = handle.ciphers_mut().delete_folder(id2);
        assert!(result.is_err());
    }

    #[test]
    fn folder_delete_unassigns_ciphers() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let folder_id = handle.ciphers_mut().create_folder("Social").unwrap();

        // Add cipher assigned to folder
        let input = CipherInput {
            name: "Twitter".into(),
            folder_id: Some(folder_id),
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Verify folder assignment
        let cipher = handle.ciphers().get_cipher(cipher_id).unwrap();
        match cipher {
            CipherRead::Decrypted(c) => assert_eq!(c.folder_id, Some(folder_id)),
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Delete folder
        handle.ciphers_mut().delete_folder(folder_id).unwrap();

        // Verify cipher is now unassigned
        let cipher = handle.ciphers().get_cipher(cipher_id).unwrap();
        match cipher {
            CipherRead::Decrypted(c) => {
                assert_eq!(
                    c.folder_id, None,
                    "cipher should be unassigned after folder delete"
                );
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn folder_move_cipher_between_folders() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let folder_a = handle.ciphers_mut().create_folder("A").unwrap();
        let folder_b = handle.ciphers_mut().create_folder("B").unwrap();

        // Add cipher to folder A
        let input = CipherInput {
            name: "Test".into(),
            folder_id: Some(folder_a),
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Move to folder B via update_cipher
        let updated = CipherInput {
            name: "Test".into(),
            folder_id: Some(folder_b),
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        handle
            .ciphers_mut()
            .update_cipher(cipher_id, &updated)
            .unwrap();

        // Verify
        let cipher = handle.ciphers().get_cipher(cipher_id).unwrap();
        match cipher {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.folder_id, Some(folder_b));
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    // MISS-1: rotate_root_key re-encrypts all ciphers
    // P4 remainder: the avatar envelope is SGK-epoch-bound; both rotation
    // flows must re-encrypt it, or avatar_get fails after rotation.
    fn write_test_avatar(
        handle: &VaultHandle,
        dir: &std::path::Path,
    ) -> (Vec<u8>, Vec<u8>, zeroize::Zeroizing<[u8; 32]>) {
        let plaintext = b"fake-png-image-bytes".to_vec();
        let old_key = handle.derive_avatar_key().expect("avatar key in test");
        let blob = crate::vault::avatar::encrypt_avatar(&old_key, &plaintext).unwrap();
        std::fs::write(dir.join("meta/avatar.enc"), &blob).unwrap();
        (plaintext, blob, old_key)
    }

    #[test]
    fn rotate_root_key_re_encrypts_avatar() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let (plaintext, old_blob, old_key) = write_test_avatar(&handle, dir.path());

        let old_epoch = handle.unlocked().current_epoch;
        handle.keys_mut().rotate_root_key().unwrap();
        assert_eq!(handle.unlocked().current_epoch, old_epoch + 1);

        let stored = std::fs::read(dir.path().join("meta/avatar.enc")).unwrap();
        assert_ne!(stored, old_blob, "avatar blob must be re-encrypted");
        let roundtrip =
            crate::vault::avatar::decrypt_avatar(&handle.derive_avatar_key().unwrap(), &stored)
                .unwrap();
        assert_eq!(roundtrip, plaintext);
        assert!(
            crate::vault::avatar::decrypt_avatar(&old_key, &stored).is_err(),
            "stale-epoch key must not decrypt the avatar"
        );
    }

    #[test]
    fn revoke_device_and_rekey_re_encrypts_avatar() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let _dev2_id = enroll_second_device(&mut handle, dir.path(), &password);
        let dev3_id = enroll_third_device(&mut handle, dir.path());
        let (plaintext, old_blob, old_key) = write_test_avatar(&handle, dir.path());

        handle.keys_mut().revoke_device_and_rekey(dev3_id).unwrap();

        let stored = std::fs::read(dir.path().join("meta/avatar.enc")).unwrap();
        assert_ne!(stored, old_blob, "avatar blob must be re-encrypted");
        let roundtrip =
            crate::vault::avatar::decrypt_avatar(&handle.derive_avatar_key().unwrap(), &stored)
                .unwrap();
        assert_eq!(roundtrip, plaintext);
        assert!(crate::vault::avatar::decrypt_avatar(&old_key, &stored).is_err());
    }

    #[test]
    fn avatar_reads_legacy_sgk_blobs() {
        // Pre-re-home vaults carry avatars encrypted under the legacy
        // SGK epoch-bound derivation; the flexible read must open them
        // until a rotation or avatar write migrates the blob.
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let sgk = handle.unlocked().sgk().expect("founder holds sgk").clone();
        let legacy_key = sgk.derive_avatar_key(sgk.epoch());
        let plaintext = b"legacy-avatar".to_vec();
        let blob = crate::vault::avatar::encrypt_avatar(&legacy_key, &plaintext).unwrap();
        std::fs::write(dir.path().join("meta/avatar.enc"), &blob).unwrap();
        let opened = handle.decrypt_avatar_blob(&blob).unwrap();
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn rotate_root_key_re_encrypts_ciphers() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Add some ciphers
        let input1 = CipherInput {
            name: "GitHub".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user@gh.com".into()),
                password: Some("secret123".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: true,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id1 = handle.ciphers_mut().add_cipher(&input1).unwrap();

        let input2 = CipherInput {
            name: "AWS".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("admin".into()),
                password: Some("aws-key".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id2 = handle.ciphers_mut().add_cipher(&input2).unwrap();

        // Capture old epoch
        let old_epoch = handle.unlocked().current_epoch;

        // Rotate root key
        handle.keys_mut().rotate_root_key().unwrap();

        // Verify epoch incremented
        let new_epoch = handle.unlocked().current_epoch;
        assert_eq!(new_epoch, old_epoch + 1);

        // Verify both ciphers still decrypt correctly
        match handle.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "GitHub");
                assert!(c.favorite);
                match &c.kind {
                    crate::types::CipherKind::Login(d) => {
                        assert_eq!(d.username.as_deref(), Some("user@gh.com"));
                        assert_eq!(d.password.as_deref(), Some("secret123"));
                    }
                    _ => panic!("expected login"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        match handle.ciphers().get_cipher(id2).unwrap() {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "AWS");
                match &c.kind {
                    crate::types::CipherKind::Login(d) => {
                        assert_eq!(d.password.as_deref(), Some("aws-key"));
                    }
                    _ => panic!("expected login"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Verify persistence: re-open vault and verify decryption still works
        let password2 = password.clone();
        let mut handle2 = VaultHandle::open(dir.path()).unwrap();
        handle2.unlock(&password2).unwrap();
        assert_eq!(handle2.unlocked().current_epoch, new_epoch);

        match handle2.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "GitHub"),
            CipherRead::Locked(_) => panic!("expected decrypted after re-open"),
        }
    }

    #[test]
    fn test_index_fast_lookup_and_auto_heal() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // 1. Initial empty index is created on unlock/load/add
        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 0);

        // Verify index.enc exists
        let index_path = handle.path.join("meta/index.enc");
        assert!(index_path.exists());

        // 2. Add some ciphers - should automatically update index
        let _id1 = handle
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = CipherInput::default();
                ci.name = "GH1".into();
                ci
            })
            .unwrap();

        let _id2 = handle
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = CipherInput::default();
                ci.name = "AWS1".into();
                ci
            })
            .unwrap();

        // List metadata - should read from index.enc
        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 2);
        assert!(metas.iter().any(|m| m.name == "GH1"));
        assert!(metas.iter().any(|m| m.name == "AWS1"));

        // 3. Test Auto-Heal: corrupt the index.enc by writing junk bytes to it
        std::fs::write(&index_path, b"corrupted-junk-bytes").unwrap();

        // List metadata should trigger decryption failure on index, then auto-heal,
        // scan ciphers folder, rebuild index, and return valid metadata
        let metas_healed = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas_healed.len(), 2);
        assert!(metas_healed.iter().any(|m| m.name == "GH1"));
        assert!(metas_healed.iter().any(|m| m.name == "AWS1"));

        // Verify that index.enc was automatically rewritten and is now healthy again
        let envelope_bytes = std::fs::read(&index_path).unwrap();
        let unlocked = handle.unlocked();
        let index_key = crate::crypto::hkdf_derive::derive_index_key(&unlocked.meta_ikm()).unwrap();
        let decoded = index::decrypt_index(handle.vault_id, &envelope_bytes, &index_key).unwrap();
        assert_eq!(decoded.len(), 2);
    }

    #[test]
    fn archive_unarchive_roundtrip() {
        let (dir, password) = create_test_vault();
        let path = dir.path();
        let mut handle = VaultHandle::open(path).unwrap();
        handle.unlock(&password).unwrap();

        // Add a cipher
        let input = {
            let mut ci = CipherInput::default();
            ci.name = "ArchiveMe".into();
            ci.kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("arch@example.com".into()),
                password: Some("s3cret".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            ci
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Verify it appears in list
        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 1);
        assert_eq!(metas[0].id, cipher_id);
        assert!(!metas[0].archived);

        // Archive it
        handle.ciphers_mut().archive_cipher(cipher_id).unwrap();

        // Should NOT appear in normal list
        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert!(
            metas.is_empty(),
            "archived cipher should not appear in list"
        );

        // Should appear in archived list
        let archived = handle.ciphers().list_archived_meta().unwrap();
        assert_eq!(archived.len(), 1);
        assert_eq!(archived[0].id, cipher_id);
        assert!(archived[0].archived);

        // Verify cipher data still intact
        let cipher = match handle.ciphers().get_cipher(cipher_id).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("expected decrypted"),
        };
        assert_eq!(cipher.name, "ArchiveMe");
        assert!(cipher.archived);

        // Unarchive
        handle.ciphers_mut().unarchive_cipher(cipher_id).unwrap();

        // Should reappear in normal list
        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 1);
        assert!(!metas[0].archived);

        // Archived list should be empty
        let archived = handle.ciphers().list_archived_meta().unwrap();
        assert!(archived.is_empty());
    }

    #[test]
    fn archive_idempotent() {
        let (dir, password) = create_test_vault();
        let path = dir.path();
        let mut handle = VaultHandle::open(path).unwrap();
        handle.unlock(&password).unwrap();

        let input = {
            let mut ci = CipherInput::default();
            ci.name = "DoubleArchive".into();
            ci
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Archive twice should not error
        handle.ciphers_mut().archive_cipher(cipher_id).unwrap();
        handle.ciphers_mut().archive_cipher(cipher_id).unwrap();

        let archived = handle.ciphers().list_archived_meta().unwrap();
        assert_eq!(archived.len(), 1);

        // Unarchive twice should not error
        handle.ciphers_mut().unarchive_cipher(cipher_id).unwrap();
        handle.ciphers_mut().unarchive_cipher(cipher_id).unwrap();

        let metas = handle.ciphers().list_cipher_meta().unwrap();
        assert_eq!(metas.len(), 1);
    }

    // ── S1a-2: join ceremony tracer ──

    use crate::error::SyncError as TestSyncError;

    /// Thin end-to-end walking skeleton: invite → introduction →
    /// approval → sync → member unlock (own password) → member write →
    /// owner-side role verification. Every layer is real (git transport,
    /// member KDF material, role enforcement); the surface is
    /// intentionally CLI-thin.
    #[test]
    fn member_join_tracer_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();

        // Owner: invite an editor. The code travels out-of-band.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();

        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Ship the pending invite to the joiner (thin tracer: a normal
        // sync cycle instead of the provider grant of the full join
        // queue).
        engine_o.commit_all(&repo_o, "invite").unwrap();

        // Joiner: clone the vault, introduce with the code + own password.
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();

        // Pre-approval: the joiner can open the clone; the local device
        // identity survives and unlock fails clearly (no keywrap yet).
        let mut early = VaultHandle::open(&joiner_path).unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        assert_eq!(early.device_id, intro.device_id);
        assert!(early.unlock("member-pass").is_err());
        drop(early);

        // Owner: approve (enrolls the device, wraps the Root Key to it,
        // writes the member record + binding with the invite's role).
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // Joiner: pull the approval artifacts and unlock with their OWN
        // password.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        assert_ne!(joiner.device_id, handle.device_id);
        // Wrong password records a failed attempt (brute-force protection
        // covers member passwords too); the correct one still works.
        assert!(joiner.unlock("wrong-pass").is_err());
        assert!(
            joiner_path.join("meta/kdf-attempts.json").exists(),
            "failed member unlock attempts must record"
        );
        joiner.unlock("member-pass").unwrap();

        // Member writes a cipher; the owner pulls and the role-aware
        // verification admits the Editor's cipher write.
        let input = CipherInput {
            name: "FromMember".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("member".into()),
                password: Some("pw".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let cid = joiner.ciphers_mut().add_cipher(&input).unwrap();
        let joiner_seal = joiner.devkey_seal();
        let engine_j2 = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner.device_id.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j2.commit_all(&repo_j, "member cipher").unwrap();

        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        let merged_oid = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert!(
            engine_o
                .verify_commit_signatures(&repo_o, &[merged_oid])
                .is_ok(),
            "member editor cipher commit must verify"
        );

        // The member still reads what they wrote after the round trip.
        match joiner.ciphers().get_cipher(cid).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "FromMember"),
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Role refusal: the member's meta write is refused ON PULL
        // (meta catch-all is Admin) — the owner fetches the commit and
        // the verification walk rejects it before any merge/checkout.
        // Hostile-author bypass: the staged-path-set filter would leave
        // this write unstaged (pinned by
        // staged_path_set_filters_unwritable_member_writes); this test
        // pins the walk itself.
        std::fs::write(joiner_path.join("meta/epoch.json"), b"{\"epoch\":9}").unwrap();
        engine_j2
            .commit_all_unfiltered(&repo_j, "member meta")
            .unwrap();
        let head_before = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        let pulled_meta = engine_o.pull(&repo_o, "joiner");
        assert!(
            matches!(
                &pulled_meta,
                Err(BaluardError::Sync(TestSyncError::PolicyViolation { .. }))
            ),
            "member meta push must be refused on pull, got {pulled_meta:?}"
        );
        let head_after = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_after, head_before, "refused pull must not move HEAD");
    }

    /// S1a-3: the trust dial bites at approval. An Admin invite is
    /// refused until the joiner's contact card is imported AND verified
    /// (Level 2 code check), and the introduction must carry an identity
    /// signature binding the device keys to the verified card. After the
    /// code check the approval succeeds and the Admin's meta writes are
    /// admitted (contrast with the Editor refusal in the S1a-2 tracer).
    #[test]
    fn member_join_trust_dial_enforced() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();

        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();

        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();

        // Gate 1: Admin role, card NOT imported yet → refused, invite
        // stays pending (retryable).
        let refused = handle.spaces_mut().approve_join(&intro_code);
        assert!(
            refused.is_err(),
            "unverified admin join must be refused: {refused:?}"
        );

        // Owner imports the joiner's card (Level 1: Channel), runs the
        // code check (both sides derive the same code), marks Verified.
        let trust = handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        assert_eq!(
            trust,
            crate::vault::contacts::ContactTrust::Channel,
            "import lands at Channel"
        );
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let card = intro.contact_card.as_ref().unwrap();
        let owner_view = crate::vault::contacts::load_contacts(
            &owner_path,
            &handle.peers().contacts_key().unwrap(),
        )
        .unwrap();
        let imported = owner_view
            .iter()
            .find(|e| e.card.identity_signing_pubkey == card.card.identity_signing_pubkey)
            .unwrap();
        assert_eq!(
            imported.card.verification_code(),
            card.card.verification_code(),
            "code check must derive the same code on both sides"
        );
        handle
            .peers_mut()
            .contacts_mark_verified(&card.card.identity_signing_pubkey)
            .unwrap();

        // Gate 2: verified contact → approval succeeds.
        let member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // Joiner pulls, unlocks, and their ADMIN meta write is admitted
        // (contrast with the Editor refusal in member_roles_enforced).
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        std::fs::write(joiner_path.join("meta/epoch.json"), b"{\"epoch\":5}").unwrap();
        let joiner_seal = joiner.devkey_seal();
        let engine_j2 = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner.device_id.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j2.commit_all(&repo_j, "admin meta").unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        let merged = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert!(
            engine_o
                .verify_commit_signatures(&repo_o, &[merged])
                .is_ok(),
            "admin meta write must verify"
        );

        // Member record carries the invite's role.
        let member_file = owner_path
            .join("meta/members")
            .join(format!("{member_id}.json"));
        let record: crate::vault::members::MemberFile =
            serde_json::from_str(&std::fs::read_to_string(&member_file).unwrap()).unwrap();
        assert_eq!(record.role, crate::vault::members::MemberRole::Admin);
    }

    /// S3-6: request-access JIT end-to-end across two devices. The joiner
    /// submits a sealed ask, the owner's inbox decrypts it, approval issues
    /// the grant + mints the per-member wrap + consumes the file, and a
    /// second ask dies by denial. Ship legs ride the real sync engine.
    // S3-7b: the full team-shape flip ceremony. Owner + Editor joiner
    // through the standard ceremony; prepare, flip, ship, pull, and both
    // unlock paths must land on the same meta keys with the joiner
    // holding no Root Key.
    #[test]
    fn space_migrate_moves_history_and_followers_adopt() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Origin = bare A; ship the initial state.
        let bare_a = tempfile::tempdir().unwrap();
        git2::Repository::init_opts(
            bare_a.path(),
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        repo_o
            .remote("origin", bare_a.path().to_str().unwrap())
            .unwrap();
        // First-ever push: the bare remote has nothing to pull, so the
        // canonical cycle's pull leg would fail — push directly.
        engine_o.push(&repo_o, "origin").unwrap();

        // A follower cloned from A before the migration.
        let follower_path = temp.path().join("follower");
        git2::Repository::clone(bare_a.path().to_str().unwrap(), &follower_path).unwrap();
        let engine_f = crate::sync::engine::SyncEngine::new(&follower_path, "follower", None);

        // Destination: bare B.
        let bare_b = tempfile::tempdir().unwrap();
        git2::Repository::init_opts(
            bare_b.path(),
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let to_url = bare_b.path().to_str().unwrap().to_string();

        // Refusals first: same address, unsupported scheme, no origin.
        let err = engine_o
            .migrate_remote(&repo_o, bare_a.path().to_str().unwrap())
            .unwrap_err();
        assert!(err.to_string().contains("already the sync address"));
        let err = engine_o.migrate_remote(&repo_o, "ftp://nope").unwrap_err();
        assert!(err.to_string().contains("unsupported URL scheme"));
        let bare_repo = git2::Repository::init_bare(temp.path().join("norepo")).unwrap();
        let err = engine_o.migrate_remote(&bare_repo, &to_url).unwrap_err();
        assert!(err.to_string().contains("no sync address"));

        // Migrate: announcement on A, history on B, origin re-pointed.
        let report = engine_o.migrate_remote(&repo_o, &to_url).unwrap();
        assert_eq!(report.to, to_url);
        let origin_url = repo_o
            .find_remote("origin")
            .unwrap()
            .url()
            .unwrap()
            .to_string();
        assert_eq!(origin_url, to_url);
        assert_eq!(
            crate::sync::engine::read_remote_announcement(&owner_path).as_deref(),
            Some(to_url.as_str())
        );

        // B carries the vault head; A carries the announcement commit.
        let vault_head = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        let bare_b_repo = git2::Repository::open_bare(bare_b.path()).unwrap();
        assert_eq!(
            bare_b_repo
                .find_reference("refs/heads/main")
                .unwrap()
                .peel_to_commit()
                .unwrap()
                .id(),
            vault_head
        );
        let bare_a_repo = git2::Repository::open_bare(bare_a.path()).unwrap();
        let a_head = bare_a_repo
            .find_reference("refs/heads/main")
            .unwrap()
            .peel_to_commit()
            .unwrap();
        let a_tree = a_head.tree().unwrap();
        assert!(
            a_tree
                .get_path(std::path::Path::new("meta/remote.json"))
                .is_ok(),
            "announcement committed on the old remote"
        );

        // The follower adopts on its next two cycles: cycle 1 pulls the
        // announcement from A.
        let repo_f = engine_f.open_repo().unwrap();
        engine_f.run_sync_cycle(&repo_f).unwrap();

        // Post-migration write on B: owner creates an entry or commits a file
        // and pushes directly to B (the active origin). This commit exists
        // ONLY on B, never on A.
        std::fs::write(owner_path.join("meta/notice.txt"), b"only on B").unwrap();
        engine_o
            .commit_all(&repo_o, "post-migration commit on new remote")
            .unwrap();
        engine_o.push(&repo_o, "origin").unwrap();
        let new_head = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert_ne!(new_head, vault_head);

        // Cycle 2: follower re-points to B and pulls the post-migration commit.
        engine_f.run_sync_cycle(&repo_f).unwrap();
        let follower_origin = repo_f
            .find_remote("origin")
            .unwrap()
            .url()
            .unwrap()
            .to_string();
        assert_eq!(follower_origin, to_url, "follower re-pointed itself");
        assert_eq!(
            repo_f.head().unwrap().peel_to_commit().unwrap().id(),
            new_head,
            "follower converged on the new remote with new commit"
        );

        // Idempotent follow: a third cycle changes nothing.
        assert!(!engine_f.apply_remote_announcement(&repo_f).unwrap());

        // Rollback test: migrate to an un-pushable remote aborts cleanly,
        // leaving origin and HEAD on B untouched.
        let bad_remote = temp.path().join("nonexistent_bare.git");
        let pre_fail_head = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert!(
            engine_o
                .migrate_remote(&repo_o, bad_remote.to_str().unwrap())
                .is_err()
        );
        assert_eq!(
            repo_o.find_remote("origin").unwrap().url().unwrap(),
            to_url,
            "origin was rolled back after failed migration"
        );
        // No-reset rollback (review): the aborted attempt's pointer
        // commit stays local and unpushed — a reset --hard would
        // discard any user work commit_all had swept in. Re-running
        // migrate converges on top of it.
        assert_ne!(
            repo_o.head().unwrap().peel_to_commit().unwrap().id(),
            pre_fail_head,
            "aborted migration leaves its commit local, origin restored"
        );

        // Manual repoint override: setting origin does not get reverted by apply_remote_announcement.
        let bare_c = tempfile::tempdir().unwrap();
        git2::Repository::init_opts(
            bare_c.path(),
            git2::RepositoryInitOptions::new()
                .bare(true)
                .initial_head("main"),
        )
        .unwrap();
        let c_url = bare_c.path().to_str().unwrap().to_string();
        repo_f.remote_set_url("origin", &c_url).unwrap();
        assert!(!engine_f.apply_remote_announcement(&repo_f).unwrap());
        assert_eq!(
            repo_f.find_remote("origin").unwrap().url().unwrap(),
            c_url,
            "manual repoint was not clobbered"
        );
    }

    #[test]
    fn quorum_two_admin_rotation_needs_distinct_approvers() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Standard join ceremony with an ADMIN member (the second
        // approver). The invite reaches the clone because it commits
        // before the clone.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        // S1a: elevated roles require a Verified contact — import the
        // joiner's card from the intro and run the Level 2 upgrade.
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let contacts = handle.peers().contacts_list().unwrap();
        let joiner_card = contacts
            .iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .expect("imported joiner card");
        handle
            .peers_mut()
            .contacts_mark_verified(&joiner_card.card.identity_signing_pubkey)
            .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        // Raise the threshold BEFORE the joiner's first pull so both
        // devices read the same setting.
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        engine_o.commit_all(&repo_o, "approve + quorum").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert_eq!(joiner.get_settings().unwrap().quorum_admin_ops, Some(2));
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;

        // First admin raises the ask: refused, record on file.
        let err = handle
            .keys_mut()
            .rotate_root_key()
            .expect_err("solo rotation must wait for quorum");
        assert!(err.to_string().contains("admin approvals"), "{err}");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "rotate_root_key");
        assert_eq!(pending[0].required, 2);
        // Same admin again: cannot self-confirm.
        let err = handle
            .keys_mut()
            .rotate_root_key()
            .expect_err("self-confirm");
        assert!(err.to_string().contains("different admin"), "{err}");

        // The record rides git: ship it, the second admin pulls, and
        // their confirming call runs the rotation on their device.
        engine_o.commit_all(&repo_o, "pending ask").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        joiner
            .keys_mut()
            .rotate_root_key()
            .expect("second admin confirms");
        assert!(joiner.spaces().pending_op_approvals().is_empty());

        // The confirming rotation mutated the JOINER's clone; ship it
        // back so the two devices converge before anything else (the
        // owner must re-unlock: its handle holds the pre-rotation root).
        let engine_js = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_js = engine_js.open_repo().unwrap();
        engine_js.commit_all(&repo_js, "joiner rotation").unwrap();
        drop(repo_js);
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        drop(handle);
        let mut handle = VaultHandle::open(&owner_path).unwrap();
        handle.unlock("owner-pass").unwrap();

        // Threshold-2 member_remove end to end (the double-precheck and
        // internal-rotation regression legs): the extra Editor is the
        // removal target.
        let code_e = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite extra").unwrap();
        let extra_path = temp.path().join("extra");
        git2::Repository::clone(owner_path.to_str().unwrap(), &extra_path).unwrap();
        let intro_e = crate::vault::members::create_introduction(
            &extra_path,
            &code_e,
            "extra-pass",
            "ExtraDevice",
        )
        .unwrap();
        let extra_id = handle.spaces_mut().approve_join(&intro_e).unwrap();
        engine_o.commit_all(&repo_o, "approve extra").unwrap();

        // Owner initiates the removal: refused, ask on file.
        let err = handle
            .spaces_mut()
            .member_remove(&[extra_id])
            .expect_err("solo removal must wait for quorum");
        assert!(err.to_string().contains("admin approvals"), "{err}");
        engine_o.commit_all(&repo_o, "pending removal ask").unwrap();

        // The second admin pulls and confirms: the removal completes —
        // the internal precheck re-validation must NOT re-enter the
        // gate, and the offboarding rotation must run ungated.
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        joiner
            .spaces_mut()
            .member_remove(&[extra_id])
            .expect("removal confirms");
        assert!(joiner.spaces().pending_op_approvals().is_empty());
        let extra_row = crate::vault::members::member_file_by_id(&joiner_path, extra_id).unwrap();
        assert!(extra_row.removed.is_some(), "target tombstoned");
    }

    // ── §13: owner recovery — ownership_claim + owner-targeted reset ──

    /// Default threshold (1): an admin claims ownership in one step —
    /// the family path. Roles swap between EXISTING rows, the demoted
    /// owner stays an admin, and the event log records the claim. The
    /// demoted owner (now admin) can then reset the new owner's row;
    /// the successor inherits the Owner role so the owner rejoins as
    /// self. The new owner cannot claim (only admins) nor self-reset.
    #[test]
    fn admin_claims_ownership_and_owner_reset_rejoins() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let contacts = handle.peers().contacts_list().unwrap();
        let joiner_card = contacts
            .iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .expect("imported joiner card");
        handle
            .peers_mut()
            .contacts_mark_verified(&joiner_card.card.identity_signing_pubkey)
            .unwrap();
        let joiner_member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();

        let old_owner_member_id = crate::vault::members::owner_member_id(&owner_path).unwrap();
        joiner
            .spaces_mut()
            .ownership_claim(joiner_member_id)
            .expect("threshold-1 claim executes");

        // The swap mutated the JOINER's clone; ship it back so the
        // owner's disk carries the new roles (a role swap does not
        // rotate keys, so no re-unlock is needed).
        let joiner_device = joiner.device_id;
        let joiner_seal = joiner.devkey_seal();
        let engine_js = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_js = engine_js.open_repo().unwrap();
        engine_js.commit_all(&repo_js, "claim").unwrap();
        drop(repo_js);
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();

        assert_eq!(
            crate::vault::members::owner_member_id(&owner_path),
            Some(joiner_member_id),
            "claimant owns the vault"
        );
        let old_row =
            crate::vault::members::member_file_by_id(&owner_path, old_owner_member_id).unwrap();
        assert_eq!(old_row.role, crate::vault::members::MemberRole::Admin);
        assert!(joiner.spaces().pending_op_approvals().is_empty());
        assert_eq!(
            joiner
                .spaces()
                .share_events(50)
                .unwrap()
                .last()
                .unwrap()
                .kind,
            crate::vault::events::ShareEventKind::OwnershipClaimed
        );

        // The new owner is not an admin: cannot claim (no-op for them).
        let err = joiner
            .spaces_mut()
            .ownership_claim(joiner_member_id)
            .expect_err("owner cannot claim");
        assert!(err.to_string().contains("only an admin"), "{err}");

        // The demoted owner (now admin) resets the new owner's row; the
        // successor inherits the Owner role, so the owner rejoins as self.
        let (successor_id, _reset_code) = handle
            .spaces_mut()
            .member_reset(joiner_member_id, None)
            .expect("admin resets an owner row per the family path");
        let successor =
            crate::vault::members::member_file_by_id(&owner_path, successor_id).unwrap();
        assert_eq!(successor.role, crate::vault::members::MemberRole::Owner);

        // The self-reset guard survives the owner-target lift.
        let joiner_member =
            crate::vault::members::member_id_for_device(&joiner_path, joiner.device_id);
        assert_eq!(joiner_member, Some(joiner_member_id));
        assert!(
            joiner
                .spaces_mut()
                .member_reset(joiner_member_id, None)
                .is_err(),
            "self-reset"
        );
    }

    /// Threshold 2: the claim becomes a two-admin ask. The ask binds
    /// BOTH member ids (a changed owner means a different digest, so a
    /// stale ask can never execute against a new owner), the owner
    /// cannot co-approve (not an admin — the one-admin stall is real
    /// and surfaced), and the second admin's confirming call executes
    /// the swap on their clone.
    #[test]
    fn ownership_claim_threshold_two_needs_distinct_admins() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Two admin joiners through the standard ceremony (Admin needs a
        // Verified contact); the threshold rises before any pull.
        let mut joiner_dirs = Vec::new();
        let mut joiner_members = Vec::new();
        for i in 0..2 {
            let code = handle
                .spaces_mut()
                .invite_create(crate::vault::members::MemberRole::Admin, None)
                .unwrap();
            engine_o.commit_all(&repo_o, "invite").unwrap();
            let joiner_path = temp.path().join(format!("joiner{i}")).into_boxed_path();
            git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
            let intro_code = crate::vault::members::create_introduction(
                &joiner_path,
                &code,
                "member-pass",
                &format!("MemberDevice{i}"),
            )
            .unwrap();
            handle
                .peers_mut()
                .contacts_import_intro(&intro_code)
                .unwrap();
            let contacts = handle.peers().contacts_list().unwrap();
            let card = contacts
                .iter()
                .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
                .expect("imported joiner card");
            handle
                .peers_mut()
                .contacts_mark_verified(&card.card.identity_signing_pubkey)
                .unwrap();
            joiner_members.push(handle.spaces_mut().approve_join(&intro_code).unwrap());
            engine_o.commit_all(&repo_o, "approve").unwrap();
            joiner_dirs.push(joiner_path);
        }
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        engine_o.commit_all(&repo_o, "quorum").unwrap();

        let mut joiner_handles = Vec::new();
        let mut joiner_engines = Vec::new();
        for (i, path) in joiner_dirs.iter().enumerate() {
            let engine = crate::sync::engine::SyncEngine::new(path, "pull-only", None);
            let repo = engine.open_repo().unwrap();
            engine.pull(&repo, "origin").unwrap();
            drop(repo);
            let mut h = VaultHandle::open(path).unwrap();
            h.unlock("member-pass").unwrap();
            assert_eq!(h.get_settings().unwrap().quorum_admin_ops, Some(2));
            let seal = h.devkey_seal();
            let device = h.device_id;
            joiner_engines.push(crate::sync::engine::SyncEngine::new(
                path,
                &device.to_string(),
                seal.as_deref(),
            ));
            joiner_handles.push(h);
            let _ = i;
        }
        let admin1 = joiner_handles.first_mut().expect("admin1");

        // Ask: refused solo, record on file at the live bar.
        let err = admin1
            .spaces_mut()
            .ownership_claim(joiner_members[0])
            .expect_err("solo claim must wait for quorum");
        assert!(err.to_string().contains("admin approvals"), "{err}");
        let pending = admin1.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "ownership_claim");
        assert_eq!(pending[0].required, 2);
        let err = admin1
            .spaces_mut()
            .ownership_claim(joiner_members[0])
            .expect_err("self-confirm");
        assert!(err.to_string().contains("different admin"), "{err}");

        // The owner is not an admin: cannot co-approve a claim. With a
        // single admin this vault would stall — the UI surfaces the
        // pending ask; the doctrine answers with "raise admins first".
        let err = handle
            .spaces_mut()
            .ownership_claim(joiner_members[0])
            .expect_err("owner cannot approve");
        assert!(err.to_string().contains("only an admin"), "{err}");

        // The digest binds BOTH ids: a changed owner is a different ask.
        let old_owner = crate::vault::members::owner_member_id(&owner_path).unwrap();
        let d_real = crate::vault::approvals::op_digest(
            "ownership_claim",
            &serde_json::json!({"new_owner_id": joiner_members[0], "old_owner_id": old_owner}),
        );
        let d_other = crate::vault::approvals::op_digest(
            "ownership_claim",
            &serde_json::json!({"new_owner_id": joiner_members[0], "old_owner_id": uuid::Uuid::new_v4()}),
        );
        assert_ne!(d_real, d_other, "stale asks cannot match a new owner");

        // Ship the ask: joiner1 commits, the owner pulls it in, and the
        // second admin fetches it from origin before confirming.
        let repo1 = joiner_engines[0].open_repo().unwrap();
        joiner_engines[0].commit_all(&repo1, "pending ask").unwrap();
        drop(repo1);
        repo_o
            .remote("joiner1", joiner_dirs[0].to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner1").unwrap();
        let repo2 = joiner_engines[1].open_repo().unwrap();
        joiner_engines[1].pull(&repo2, "origin").unwrap();
        drop(repo2);

        joiner_handles[1]
            .spaces_mut()
            .ownership_claim(joiner_members[0])
            .expect("second admin confirms the SAME ask");
        assert!(joiner_handles[1].spaces().pending_op_approvals().is_empty());
        // The ask names the CLAIMANT: the confirming admin executes
        // admin1's takeover, not their own.
        assert_eq!(
            crate::vault::members::owner_member_id(&joiner_dirs[1]),
            Some(joiner_members[0]),
            "the claimant owns the vault"
        );
        let old_row = crate::vault::members::member_file_by_id(&joiner_dirs[1], old_owner).unwrap();
        assert_eq!(old_row.role, crate::vault::members::MemberRole::Admin);
    }

    /// Threshold-2 transfer twin (review F4): only the OWNER initiates a
    /// voluntary transfer, but an ADMIN completes it — the house
    /// re-call-to-confirm pattern. Without the confirmer path the ask
    /// could never reach quorum (the owner self-confirm is refused and
    /// no second owner exists).
    #[test]
    fn transfer_threshold_two_admin_confirms_owner_ask() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // One admin joiner through the standard ceremony (Admin needs a
        // Verified contact); the threshold rises before the pull.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let contacts = handle.peers().contacts_list().unwrap();
        let card = contacts
            .iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .expect("imported joiner card");
        handle
            .peers_mut()
            .contacts_mark_verified(&card.card.identity_signing_pubkey)
            .unwrap();
        let admin1_member = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve").unwrap();
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        engine_o.commit_all(&repo_o, "quorum").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "pull-only", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut admin1 = VaultHandle::open(&joiner_path).unwrap();
        admin1.unlock("member-pass").unwrap();
        assert_eq!(admin1.get_settings().unwrap().quorum_admin_ops, Some(2));

        // An admin cannot START a voluntary transfer — the consent is
        // the owner's call.
        let err = admin1
            .spaces_mut()
            .transfer_ownership(admin1_member)
            .expect_err("admin cannot initiate");
        assert!(err.to_string().contains("no pending"), "{err}");

        // The transfer target: a planted third-party row, so the
        // admin actor stays intact for the confirm legs.
        let editor_id = uuid::Uuid::new_v4();
        let editor_json = serde_json::json!({
            "id": editor_id,
            "display_name": "Successor",
            "role": "editor",
            "trust": "channel",
        });
        std::fs::write(
            owner_path
                .join("meta/members")
                .join(format!("{editor_id}.json")),
            editor_json.to_string(),
        )
        .unwrap();

        // The owner initiates: at threshold 2 this records a pending ask
        // (the owner's own approval is one of the required two).
        handle
            .spaces_mut()
            .transfer_ownership(editor_id)
            .expect_err("ask waits for quorum");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "transfer_ownership");
        assert_eq!(pending[0].required, 2);

        // F3: the ask's digest binds the owner of record — a swapped
        // owner makes the ask unmatchable, like the claim's rule.
        let owner_member = crate::vault::members::owner_member_id(&owner_path).unwrap();
        let d_bind = crate::vault::approvals::op_digest(
            "transfer_ownership",
            &serde_json::json!({"new_member_id": editor_id, "old_owner_id": owner_member}),
        );
        let d_swap = crate::vault::approvals::op_digest(
            "transfer_ownership",
            &serde_json::json!({"new_member_id": editor_id, "old_owner_id": uuid::Uuid::new_v4()}),
        );
        assert_ne!(d_bind, d_swap, "a stale ask cannot match a new owner");

        // F4: a fresh ask supersedes the owner's earlier transfer asks
        // (a new target invalidates the old one).
        let second_id = uuid::Uuid::new_v4();
        let second_json = serde_json::json!({
            "id": second_id,
            "display_name": "Third",
            "role": "editor",
            "trust": "channel",
        });
        std::fs::write(
            owner_path
                .join("meta/members")
                .join(format!("{second_id}.json")),
            second_json.to_string(),
        )
        .unwrap();
        handle
            .spaces_mut()
            .transfer_ownership(second_id)
            .expect_err("second ask waits for quorum");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1, "the second ask superseded the first");
        assert_eq!(
            pending[0].params.as_ref().unwrap()["new_member_id"].as_str(),
            Some(second_id.to_string().as_str()),
        );
        handle
            .spaces_mut()
            .transfer_ownership(editor_id)
            .expect_err("re-ask waits for quorum");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1, "the re-ask superseded the second ask");
        assert_eq!(
            pending[0].params.as_ref().unwrap()["new_member_id"].as_str(),
            Some(editor_id.to_string().as_str()),
        );

        // Ship the ask, then the admin's confirming call executes the
        // swap on their clone.
        engine_o.commit_all(&repo_o, "transfer ask").unwrap();
        let repo_j2 = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j2, "origin").unwrap();
        drop(repo_j2);

        // F2: a dead target refuses BEFORE the gate — the ask is not
        // consumed and no co-approval burns on it. The target row is
        // corrupted on the CONFIRMING device only.
        let row_path = joiner_path
            .join("meta/members")
            .join(format!("{editor_id}.json"));
        let row_bytes = std::fs::read(&row_path).unwrap();
        std::fs::write(&row_path, "not json").unwrap();
        let err = admin1
            .spaces_mut()
            .transfer_ownership(editor_id)
            .expect_err("dead target refuses");
        assert!(err.to_string().contains("does not exist"), "{err}");
        assert_eq!(
            admin1.spaces().pending_op_approvals().len(),
            1,
            "the ask survives a dead-target refusal"
        );
        std::fs::write(&row_path, row_bytes).unwrap();

        admin1
            .spaces_mut()
            .transfer_ownership(editor_id)
            .expect("admin confirms the owner's ask");
        assert!(admin1.spaces().pending_op_approvals().is_empty());
        assert_eq!(
            crate::vault::members::owner_member_id(&joiner_path),
            Some(editor_id),
            "the successor owns the vault"
        );
    }

    /// F10: deterministic transfer refusals precede the quorum gate —
    /// a self-transfer and a bogus target fail outright and record no
    /// pending ask (a doomed ask would burn a co-approval). Runs at
    /// threshold 2 so a recorded ask would be visible: under the old
    /// gate-first ordering both refusals stranded a PendingOp.
    #[test]
    fn transfer_deterministic_refusals_record_no_pending_ask() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        let owner_id = crate::vault::members::owner_member_id(dir.path()).unwrap();

        // Self-transfer refuses before the gate.
        let err = handle
            .spaces_mut()
            .transfer_ownership(owner_id)
            .unwrap_err()
            .to_string();
        assert!(err.contains("you already own"), "err: {err}");
        // A bogus target refuses before the gate.
        let err = handle
            .spaces_mut()
            .transfer_ownership(uuid::Uuid::new_v4())
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "err: {err}");
        assert!(handle.spaces().pending_op_approvals().is_empty());
    }

    /// A hand-written approvals record cannot forge a second yes: the
    /// gate counts only entries whose signature verifies against the
    /// member row's identity key, and the record self-heals on touch.
    #[test]
    fn forged_approval_record_never_executes() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        let owner_id = crate::vault::members::owner_member_id(dir.path()).unwrap();

        // Hand-written record: the owner's member id with a garbage
        // signature, format 2 so it parses. The digest folds in the
        // gate's prestate fingerprint exactly as a raised ask does.
        let mut gate_params = serde_json::json!({});
        if let Some(pre) = handle
            .spaces()
            .approval_prestate("rotate_root_key", &serde_json::json!({}))
        {
            gate_params["__prestate"] = pre;
        }
        let digest = crate::vault::approvals::op_digest("rotate_root_key", &gate_params);
        let forged = serde_json::json!({
            "format": 2,
            "kind": "rotate_root_key",
            "params_digest": digest,
            "initiated_by": owner_id,
            "initiated_at": 1,
            "required": 2,
            "approvals": [{"member": owner_id, "sig": "00"}],
            "params": {},
        });
        let rec = dir.path().join("meta/approvals").join(format!(
            "{}-{}.json",
            digest,
            &owner_id.simple().to_string()[..8]
        ));
        std::fs::create_dir_all(rec.parent().unwrap()).unwrap();
        std::fs::write(&rec, forged.to_string()).unwrap();

        // The owner's REAL call counts only its own signed entry: the
        // forged one drops, the ask stays pending, and the record
        // self-heals to the real signature.
        let err = handle.keys_mut().rotate_root_key().unwrap_err().to_string();
        assert!(err.contains("admin approvals"), "{err}");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].approvals.len(), 1);
        assert_ne!(pending[0].approvals[0].sig, "00");
    }

    #[test]
    fn team_shape_flip_two_devices() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Owner row carries the identity wrap pubkey (deterministic in
        // the keystore-less test environment).
        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();

        // Standard join ceremony: one Editor member.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // Joiner pulls, unlocks (pre-flip: Root Key path), and the admin
        // prepares the SMK. Ship the wrap + prepare state to the joiner.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert!(joiner.unlocked().holds_root(), "pre-flip member holds root");
        let joiner_device = joiner.device_id;
        drop(repo_j);
        drop(joiner);

        let prep = handle.spaces_mut().space_prepare().unwrap();
        assert!(prep.smk_fresh);
        // Plant an avatar so the flip converges it into the
        // member-visible domain (files_reencrypted 5 -> 6).
        let mut prof = handle.load_profile().unwrap();
        prof.avatar_ext = Some("png".into());
        handle.save_profile(&prof).unwrap();
        let avatar_plain = b"fake-png-image-bytes".to_vec();
        let avatar_blob = crate::vault::avatar::encrypt_avatar(
            &zeroize::Zeroizing::new(handle.derive_avatar_key().unwrap()),
            &avatar_plain,
        )
        .unwrap();
        crate::vault::write_vault_file(&owner_path.join("meta/avatar.enc"), &avatar_blob).unwrap();
        engine_o.commit_all(&repo_o, "prepare").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);

        // Flip. The joiner's device keywrap must leave the vault.
        let joiner_kw = owner_path.join(format!("meta/keywrap/{joiner_device}.json"));
        assert!(joiner_kw.exists());
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        let report = handle.spaces_mut().space_flip().unwrap();
        assert!(!report.already_flipped);
        assert_eq!(report.files_reencrypted, 6);
        assert_eq!(report.keywraps_removed, 1);
        assert!(!joiner_kw.exists());
        assert!(crate::vault::space_meta::shape_flipped(&owner_path));
        // Idempotent re-run.
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        let again = handle.spaces_mut().space_flip().unwrap();
        assert!(again.already_flipped);

        // Admin: same meta keys via the sealed store; folders readable.
        assert!(handle.unlocked().holds_root());
        assert!(handle.unlocked().smk.is_some());
        assert!(handle.ciphers().list_folders().is_ok());
        assert!(handle.get_settings().is_ok());
        engine_o.commit_all(&repo_o, "flip").unwrap();

        // Joiner pulls the flip and unlocks on the member path: no Root
        // Key, SMK in hand, meta readable.
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert!(
            !joiner.unlocked().holds_root(),
            "post-flip member holds no root"
        );
        assert!(joiner.unlocked().space_group_key.is_none());
        assert!(joiner.unlocked().smk.is_some());
        assert!(joiner.ciphers().list_folders().is_ok());
        assert!(joiner.get_settings().is_ok());
        // The avatar rode the flip into the member-visible domain: a
        // rootless member device decrypts it with the SMK-derived key.
        let avatar_stored = std::fs::read(joiner_path.join("meta/avatar.enc")).unwrap();
        assert_eq!(
            joiner.decrypt_avatar_blob(&avatar_stored).unwrap(),
            avatar_plain
        );
        // Admin-only surfaces refuse cleanly on the member device.
        assert!(joiner.keys_mut().rotate_root_key().is_err());
        assert!(joiner.spaces_mut().space_prepare().is_err());
        drop(joiner);

        // Post-flip rotation: the Root Key leaves to admins only, and the
        // SMK (plus every member's access) rides through unchanged.
        let smk_before =
            crate::vault::space_meta::open_store(&owner_path, handle.unlocked().root().unwrap())
                .unwrap();
        handle.keys_mut().rotate_root_key().unwrap();
        assert!(
            !joiner_kw.exists(),
            "rotation must not re-arm member keywraps"
        );
        let new_root = RootKey::from_bytes(
            handle_root_key_for_test(&handle)
                .try_into()
                .expect("root 64 bytes"),
        );
        let smk_after = crate::vault::space_meta::open_store(&owner_path, &new_root).unwrap();
        assert_eq!(*smk_after, *smk_before);
        assert!(handle.ciphers().list_folders().is_ok());
        engine_o.commit_all(&repo_o, "post-flip rotation").unwrap();

        // Joiner pulls the rotation and still unlocks (rootless).
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert!(!joiner.unlocked().holds_root());
        assert!(joiner.ciphers().list_folders().is_ok());
        // Review F2: the activity log survives the post-flip rotation on
        // the rotating device (read under the SMK derivation) and reads
        // clean (empty but valid) on the member.
        assert!(!handle.spaces().share_events(50).unwrap().is_empty());
        assert!(joiner.spaces().share_events(50).unwrap().is_empty());
        drop(joiner);

        // Review F1: a SECOND join ceremony on the flipped vault — the
        // approval ships no Root Key keywrap, yet join_status must
        // report approved and the new member must unlock.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Viewer, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite 2").unwrap();
        let joiner2_path = temp.path().join("joiner2");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner2_path).unwrap();
        let intro2 = crate::vault::members::create_introduction(
            &joiner2_path,
            &code,
            "member2-pass",
            "MemberDevice2",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro2).unwrap();
        engine_o.commit_all(&repo_o, "approve join 2").unwrap();
        let engine_j2 = crate::sync::engine::SyncEngine::new(&joiner2_path, "joiner2", None);
        let repo_j2 = engine_j2.open_repo().unwrap();
        engine_j2.pull(&repo_j2, "origin").unwrap();
        let (introduced, approved) = crate::vault::members::join_status(&joiner2_path);
        assert!(introduced);
        assert!(
            approved,
            "flipped-vault approval must not wait for a keywrap"
        );
        let mut joiner2 = VaultHandle::open(&joiner2_path).unwrap();
        joiner2.unlock("member2-pass").unwrap();
        assert!(!joiner2.unlocked().holds_root());
        assert!(joiner2.unlocked().smk.is_some());
    }

    // F9 (general-pass review): an ADMIN invited after the flip must get
    // the Root Key keywrap and take the admin unlock path — a second
    // admin with no admin keys cannot run a growing Space. The flip's
    // property is role-scoped: members hold nothing, admins keep keys.
    // Rotation already staged wraps for admin-mapped devices; this pins
    // invite + unlock to the same rule, and pins members still rootless.
    #[test]
    fn admin_invitee_post_flip_holds_full_powers() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Owner row carries the identity wrap pubkey (flip readiness).
        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();

        handle.spaces_mut().space_prepare().unwrap();
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        handle.spaces_mut().space_flip().unwrap();

        // Invite an ADMIN on the flipped vault.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite admin").unwrap();

        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "admin2-pass",
            "Admin2Device",
        )
        .unwrap();

        // Before the approval commit is pulled the joiner has a member
        // unlock file but no binding and no keywrap: unlock refuses.
        {
            let mut probe = VaultHandle::open(&joiner_path).unwrap();
            assert!(probe.unlock("admin2-pass").is_err());
        }

        // Elevated approval needs a Verified contact.
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let unverified = handle
            .peers()
            .contacts_list()
            .unwrap()
            .into_iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .map(|c| c.card.identity_signing_pubkey)
            .unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(&unverified)
            .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve admin join").unwrap();

        // The approval commit carries the keywrap: the joiner takes the
        // ADMIN path with their own password and holds full powers.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("admin2-pass").unwrap();
        assert!(
            joiner.unlocked().holds_root(),
            "post-flip admin invitee must hold the Root Key"
        );
        assert!(joiner.unlocked().smk.is_some());
        // Full powers: collection creation needs can-manage + the SGK.
        // The admin commits it like a real device (signed engine) so the
        // Space converges before the rotation leg.
        let cid = joiner.spaces_mut().collection_create("Admin-made").unwrap();
        let joiner_seal = joiner.devkey_seal();
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner.device_id.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_j_signed = engine_j_signed.open_repo().unwrap();
        engine_j_signed
            .commit_all(&repo_j_signed, "add collection")
            .unwrap();
        drop(joiner);

        // The owner pulls the second admin's collection, THEN rotates:
        // the rotation re-keys the collection, so it survives with its
        // content key intact.
        let repo_o = {
            let repo = engine_o.open_repo().unwrap();
            if repo.find_remote("joiner").is_err() {
                repo.remote("joiner", joiner_path.to_str().unwrap())
                    .unwrap();
            }
            repo
        };
        engine_o.pull(&repo_o, "joiner").unwrap();

        // Rotation: rotation stages keywraps for admin-mapped devices, so
        // the second admin survives it.
        handle.keys_mut().rotate_root_key().unwrap();
        engine_o.commit_all(&repo_o, "rotate").unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("admin2-pass").unwrap();
        assert!(joiner.unlocked().holds_root(), "admin survives rotation");
        // Meta reads work under the new epoch: the collection they made
        // is still listed by name.
        assert!(
            joiner
                .spaces()
                .collections_list()
                .unwrap()
                .iter()
                .any(|c| c.0 == cid)
        );
        drop(joiner);

        // An EDITOR invited on the same flipped vault (after rotation)
        // still takes the member path: rootless, member-only powers.
        let code2 = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite editor").unwrap();
        let joiner3_path = temp.path().join("joiner3");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner3_path).unwrap();
        let intro3 = crate::vault::members::create_introduction(
            &joiner3_path,
            &code2,
            "editor-pass",
            "EditorDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro3).unwrap();
        engine_o.commit_all(&repo_o, "approve editor").unwrap();
        let engine_j3 = crate::sync::engine::SyncEngine::new(&joiner3_path, "joiner3", None);
        let repo_j3 = engine_j3.open_repo().unwrap();
        engine_j3.pull(&repo_j3, "origin").unwrap();
        let mut editor = VaultHandle::open(&joiner3_path).unwrap();
        editor.unlock("editor-pass").unwrap();
        assert!(!editor.unlocked().holds_root());
        assert!(editor.unlocked().smk.is_some());
    }

    // Review Blocker on the F9 commit: a RESET admin's old device must
    // stay locked out on a flipped vault. Reset tombstones the row but
    // deliberately keeps its role field and never rotates, so the admin
    // mapping had to become tombstone-aware — otherwise the old device
    // rode the new admin unlock path with its still-valid keywrap.
    #[test]
    fn reset_locks_out_elevated_member_on_flipped_vault() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();

        handle.spaces_mut().space_prepare().unwrap();
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        handle.spaces_mut().space_flip().unwrap();

        // Admin joiner ceremony (verified contact required for the role).
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite admin").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "admin2-pass",
            "Admin2Device",
        )
        .unwrap();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let unverified = handle
            .peers()
            .contacts_list()
            .unwrap()
            .into_iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .map(|c| c.card.identity_signing_pubkey)
            .unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(&unverified)
            .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve admin join").unwrap();
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("admin2-pass").unwrap();
        assert!(joiner.unlocked().holds_root());
        let joiner_device = joiner.device_id;
        drop(joiner);

        // The owner resets the admin's row (suspected device, say). The
        // row tombstones; the role field stays; the keywrap file stays;
        // the Root Key is deliberately not rotated.
        let admin_member =
            crate::vault::members::member_id_for_device(&owner_path, joiner_device).unwrap();
        handle
            .spaces_mut()
            .member_reset(admin_member, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "reset admin").unwrap();

        // The old device pulls the tombstone and must NOT unlock: the
        // admin mapping is dead, and the member tail's space.wrap was
        // removed by the reset.
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        assert!(
            joiner.unlock("admin2-pass").is_err(),
            "a reset admin's old device must stay locked out"
        );
    }

    // Debt: threshold-2 rotation was only exercised on unflipped
    // vaults. This pins the combination: the ask needs a second admin,
    // the confirming rotation runs on the confirming device, both
    // admins converge onto the new root, and the SMK is untouched
    // (rotation-invariant), so members keep their wraps.
    #[test]
    fn quorum_rotation_on_flipped_vault_two_admins() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Flip readiness, then flip: members hold nothing, admins keep
        // keys.
        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();
        handle.spaces_mut().space_prepare().unwrap();
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        handle.spaces_mut().space_flip().unwrap();

        // Second admin through the standard verified-contact ceremony.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite admin").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "admin2-pass",
            "Admin2Device",
        )
        .unwrap();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let unverified = handle
            .peers()
            .contacts_list()
            .unwrap()
            .into_iter()
            .find(|c| c.trust == crate::vault::contacts::ContactTrust::Channel)
            .map(|c| c.card.identity_signing_pubkey)
            .unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(&unverified)
            .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        // Raise the threshold BEFORE the joiner's first pull so both
        // devices read the same setting from disk.
        let mut settings = handle.get_settings().unwrap();
        settings.quorum_admin_ops = Some(2);
        handle.save_settings(&settings).unwrap();
        engine_o.commit_all(&repo_o, "approve + quorum").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("admin2-pass").unwrap();
        assert!(
            joiner.unlocked().holds_root(),
            "admin invitee holds the root"
        );
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;

        let pre_rotation_root = RootKey::from_bytes(
            handle_root_key_for_test(&handle)
                .try_into()
                .expect("root 64 bytes"),
        );
        let pre_root_bytes = handle_root_key_for_test(&handle);
        let smk_before =
            crate::vault::space_meta::open_store(&owner_path, &pre_rotation_root).unwrap();

        // Owner raises the ask; a solo rotation must not run.
        let err = handle
            .keys_mut()
            .rotate_root_key()
            .expect_err("solo rotation must wait for quorum");
        assert!(err.to_string().contains("admin approvals"), "{err}");
        let pending = handle.spaces().pending_op_approvals();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].kind, "rotate_root_key");
        assert_eq!(pending[0].required, 2);

        // Ship the ask; the second admin's confirming call runs the
        // rotation on THEIR clone.
        engine_o.commit_all(&repo_o, "pending ask").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        joiner
            .keys_mut()
            .rotate_root_key()
            .expect("second admin confirms");
        assert!(joiner.spaces().pending_op_approvals().is_empty());
        let joiner_root_bytes = handle_root_key_for_test(&joiner);
        let new_root =
            RootKey::from_bytes(joiner_root_bytes.clone().try_into().expect("root 64 bytes"));
        assert_ne!(joiner_root_bytes, pre_root_bytes);
        // The SMK is rotation-invariant: same bytes under the new root.
        let smk_after = crate::vault::space_meta::open_store(&joiner_path, &new_root).unwrap();
        assert_eq!(*smk_after, *smk_before);

        // Converge: the rotation ships back, the owner re-unlocks and
        // adopts the new root through the P3 rekey wrap.
        let engine_js = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_js = engine_js.open_repo().unwrap();
        engine_js.commit_all(&repo_js, "joiner rotation").unwrap();
        drop(repo_js);
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        drop(handle);
        let mut handle = VaultHandle::open(&owner_path).unwrap();
        handle.unlock("owner-pass").unwrap();
        assert!(handle.unlocked().holds_root());
        let new_root_bytes = handle_root_key_for_test(&handle);
        assert_eq!(new_root_bytes, joiner_root_bytes);
        assert!(handle.spaces().pending_op_approvals().is_empty());
        // The old root no longer opens the resealed store.
        assert!(crate::vault::space_meta::open_store(&owner_path, &pre_rotation_root).is_err());
    }

    // S3-7b review F6: a live non-admin row with NO wrap pubkey but a
    // stale space.wrap file on disk must be BLOCKED by the flip gate —
    // the wrap file alone is not readiness.
    #[test]
    fn flip_refuses_member_with_stale_wrap_and_no_pubkey() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        handle.spaces_mut().space_prepare().unwrap();

        // Hostile/stale row: Editor, no wrap pubkey, but a wrap FILE.
        let m = crate::vault::members::MemberFile {
            id: uuid::Uuid::new_v4(),
            display_name: "Stale".into(),
            email: None,
            role: crate::vault::members::MemberRole::Editor,
            trust: crate::vault::members::TrustLevel::Verified,
            identity_signing_pubkey: Some(hex::encode([1u8; 32])),
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        crate::vault::members::write_member(&owner_path, &m).unwrap();
        let wrap_file = owner_path
            .join("meta/members")
            .join(m.id.to_string())
            .join("space.wrap");
        std::fs::create_dir_all(wrap_file.parent().unwrap()).unwrap();
        std::fs::write(&wrap_file, b"stale").unwrap();

        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        let err = handle.spaces_mut().space_flip().unwrap_err();
        assert!(
            err.to_string().contains(&m.id.to_string()),
            "flip must name the blocked member: {err}"
        );
        assert!(!crate::vault::space_meta::shape_flipped(&owner_path));
    }

    /// S3-7c wave centerpiece: after the flip, a granted member reads and
    /// P5 explicit staged path sets, the wedge-class regression: a
    /// member device with a stray dirty write to a git-tracked Admin-row
    /// file commits WITHOUT it (the filter leaves it unstaged), so the
    /// owner's pull of the member's legit change succeeds. Pre-filter,
    /// add_all swept the stray file into the commit and every peer's
    /// pull refused it — the unpushable-commit wedge.
    #[test]
    fn staged_path_set_filters_unwritable_member_writes() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        let probe = VaultHandle::open(&joiner_path).unwrap();
        let joiner_device = probe.device_id;
        drop(probe);
        let engine_j =
            crate::sync::engine::SyncEngine::new(&joiner_path, &joiner_device.to_string(), None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);

        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        let joiner_seal = joiner.devkey_seal();
        let joiner_member =
            crate::vault::members::member_id_for_device(&joiner_path, joiner_device).unwrap();
        drop(joiner);

        // The stray write: a git-tracked Admin-row file this Editor may
        // never author.
        let stray = joiner_path.join("meta/epoch.json");
        assert!(stray.exists(), "epoch.json must exist in the clone");
        let stray_original = std::fs::read(&stray).unwrap();
        std::fs::write(&stray, b"stray-member-write").unwrap();

        // The legitimate write: the member's own subtree (any-role row).
        let own_dir = joiner_path
            .join("meta/members")
            .join(joiner_member.to_string());
        std::fs::create_dir_all(&own_dir).unwrap();
        let probe_file = own_dir.join("probe.enc");
        std::fs::write(&probe_file, b"member-authored").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_j = engine_j.open_repo().unwrap();
        let before = repo_j.head().unwrap().peel_to_commit().unwrap();
        let stray_before = before
            .tree()
            .unwrap()
            .get_path(std::path::Path::new("meta/epoch.json"))
            .unwrap()
            .id();
        let before_id = before.id();
        drop(before);
        engine_j.commit_all(&repo_j, "member change").unwrap();
        let after = repo_j.head().unwrap().peel_to_commit().unwrap();
        assert_ne!(before_id, after.id(), "the member commit must land");
        let tree_after = after.tree().unwrap();
        let stray_after = tree_after
            .get_path(std::path::Path::new("meta/epoch.json"))
            .unwrap()
            .id();
        let members_in_tree = tree_after
            .get_path(std::path::Path::new("meta/members"))
            .is_ok();
        drop(tree_after);
        drop(after);
        // The stray rewrite stayed out of the commit: epoch.json still
        // carries its pre-stray blob, the probe rides.
        assert_eq!(
            stray_after, stray_before,
            "the stray epoch.json rewrite must not ride the commit"
        );
        assert!(members_in_tree);
        // Review F4 hygiene: the skipped stray is REVERTED in the
        // worktree, not left dirty — a permanently-dirty file would
        // wedge the sync badge and push an empty commit on every
        // autosync tick.
        let stray_now = std::fs::read(&stray).unwrap();
        assert_eq!(
            stray_now, stray_original,
            "the skipped stray must be reverted to its committed content"
        );
        drop(repo_j);

        // The owner's pull SUCCEEDS — pre-filter this refused with a
        // PolicyViolation on meta/epoch.json.
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        assert!(
            owner_path
                .join("meta/members")
                .join(joiner_member.to_string())
                .join("probe.enc")
                .exists()
        );
        let owner_epoch = std::fs::read(owner_path.join("meta/epoch.json")).unwrap();
        assert_ne!(owner_epoch, b"stray-member-write");

        // Idempotence: the next member commit skips the stray again.
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.commit_all(&repo_j, "second change").unwrap();
        let tree = repo_j
            .head()
            .unwrap()
            .peel_to_commit()
            .unwrap()
            .tree()
            .unwrap();
        assert_eq!(
            tree.get_path(std::path::Path::new("meta/epoch.json"))
                .unwrap()
                .id(),
            stray_before,
        );
    }

    /// The S3-7c member-access ceremony: a flipped joiner (no Root Key,
    /// no SGK) reads and writes collection ciphers via grant wraps,
    /// personal-flat ciphers stay invisible, trash/restore is
    /// same-domain, and root rotation keeps member access alive.
    #[test]
    fn member_collection_access_two_devices() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // The joiner engine signs with the joiner's device id (the commit
        // signer string drives the member-of lookup at verification). Pull
        // the approval first: the device identity comes from the clone.
        let probe = VaultHandle::open(&joiner_path).unwrap();
        let joiner_device = probe.device_id;
        drop(probe);
        let engine_j =
            crate::sync::engine::SyncEngine::new(&joiner_path, &joiner_device.to_string(), None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);

        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        let joiner_seal = joiner.devkey_seal();
        drop(joiner);
        let engine_j = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);

        // Prepare + flip: the joiner becomes rootless.
        handle.spaces_mut().space_prepare().unwrap();
        engine_o.commit_all(&repo_o, "prepare").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        crate::vault::space::set_purpose(&owner_path, crate::vault::space::SpacePurpose::Org)
            .unwrap();
        handle.spaces_mut().space_flip().unwrap();
        engine_o.commit_all(&repo_o, "flip").unwrap();

        let mk_login = |name: &str, pw: &str| {
            let kind = crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("u".into()),
                password: Some(pw.to_string()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            });
            {
                let mut ci = crate::types::CipherInput::default();
                ci.name = name.into();
                ci.kind = kind;
                ci
            }
        };

        // Owner grants the Editor WRITE on a new collection and seeds one
        // cipher into it; one personal cipher stays flat.
        let work = handle.spaces_mut().collection_create("Work").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        drop(joiner);
        let joiner_member =
            crate::vault::members::member_id_for_device(&owner_path, joiner_device).unwrap();
        handle
            .spaces_mut()
            .collection_grant(
                work,
                crate::vault::collections::GrantTarget::Member { id: joiner_member },
                crate::vault::collections::CollectionAccess::Write,
                None,
            )
            .unwrap();
        let seed_id = handle
            .ciphers_mut()
            .add_cipher_in_collection(&mk_login("Seeded", "seed-pass"), Some(work))
            .unwrap();
        let personal_id = handle
            .ciphers_mut()
            .add_cipher(&mk_login("Personal", "pw"))
            .unwrap();
        engine_o.commit_all(&repo_o, "seed").unwrap();

        // Joiner pulls: the collection cipher is readable via the grant
        // wrap; the personal cipher is invisible AND unreadable.
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert!(!joiner.unlocked().holds_root());
        let metas = joiner.ciphers().list_cipher_meta().unwrap();
        assert!(
            metas.iter().any(|m| m.id == seed_id),
            "seeded cipher listed"
        );
        assert!(
            !metas.iter().any(|m| m.id == personal_id),
            "personal cipher invisible"
        );
        match joiner.ciphers().get_cipher(seed_id).unwrap() {
            CipherRead::Decrypted(c) => {
                let crate::types::CipherKind::Login(l) = &c.kind else {
                    panic!("expected login")
                };
                assert_eq!(l.password.as_deref(), Some("seed-pass"));
            }
            _ => panic!("expected decrypted"),
        }
        assert!(joiner.ciphers().get_cipher(personal_id).is_err());

        // Member writes: create inside the collection, update the seeded
        // cipher. A flat create refuses (no group key).
        let own_id = joiner
            .ciphers_mut()
            .add_cipher_in_collection(&mk_login("Mine", "mine-pass"), Some(work))
            .unwrap();
        assert!(
            joiner
                .ciphers_mut()
                .add_cipher(&mk_login("Flat", "x"))
                .is_err()
        );
        joiner
            .ciphers_mut()
            .update_cipher(seed_id, &mk_login("Seeded", "rotated-pass"))
            .unwrap();

        // Member trash + restore: same-domain, back inside the dir.
        let dirs = crate::vault::collections::load_dir_map(&joiner_path);
        let work_dir = dirs.iter().find(|(_, id)| *id == work).unwrap().0.clone();
        joiner.ciphers().delete_cipher(own_id).unwrap();
        assert!(
            joiner_path
                .join(format!("trash/{work_dir}/{own_id}.enc"))
                .exists()
        );
        // §6.5 restore_policy: restoring is admin-only by default — the
        // member's restore refuses even with a live Write grant (trash
        // itself stays write-scope under the default trash_policy).
        let err = joiner
            .ciphers()
            .restore_cipher(own_id)
            .unwrap_err()
            .to_string();
        assert!(err.contains("Restoring is limited to admins"), "err: {err}");
        drop(joiner);

        // Joiner commits its writes; the owner pulls from the joiner
        // (the owner repo is the origin — add it as a remote).
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.commit_all(&repo_j, "member writes").unwrap();
        drop(repo_j);
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .map_err(|e| e.message().to_string())
            .ok();
        engine_o.pull(&repo_o, "joiner").unwrap();
        // The member's restore was refused core-side; the owner (admin)
        // restores the entry from the pulled trash commit.
        handle.ciphers().restore_cipher(own_id).unwrap();
        for (cid, want) in [(own_id, "mine-pass"), (seed_id, "rotated-pass")] {
            match handle.ciphers().get_cipher(cid).unwrap() {
                CipherRead::Decrypted(c) => {
                    let crate::types::CipherKind::Login(l) = &c.kind else {
                        panic!("expected login")
                    };
                    assert_eq!(l.password.as_deref(), Some(want));
                }
                _ => panic!("expected decrypted"),
            }
        }
        engine_o.commit_all(&repo_o, "land member writes").unwrap();

        // Root rotation: CK values are rotation-invariant, collection
        // ciphers re-key at the new epoch, and the member's grant wrap
        // still opens — access survives.
        handle.keys_mut().rotate_root_key().unwrap();
        // The rotating admin must still read its own re-keyed ciphers.
        match handle.ciphers().get_cipher(seed_id).unwrap() {
            CipherRead::Decrypted(c) => {
                let crate::types::CipherKind::Login(l) = &c.kind else {
                    panic!("expected login")
                };
                assert_eq!(l.password.as_deref(), Some("rotated-pass"));
            }
            _ => panic!("expected decrypted"),
        }
        engine_o.commit_all(&repo_o, "rotate").unwrap();
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        drop(repo_j);
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        match joiner.ciphers().get_cipher(seed_id).unwrap() {
            CipherRead::Decrypted(c) => {
                let crate::types::CipherKind::Login(l) = &c.kind else {
                    panic!("expected login")
                };
                assert_eq!(l.password.as_deref(), Some("rotated-pass"));
            }
            _ => panic!("expected decrypted"),
        }
    }

    #[test]
    fn jit_access_request_roundtrip_two_devices() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // The owner row must carry the identity wrap pubkey so the
        // approver set is non-empty (deterministic regardless of genesis
        // ordering in the keystore-less test environment).
        let owner_member =
            crate::vault::members::member_id_for_device(&owner_path, handle.device_id).unwrap();
        let mut owner_row =
            crate::vault::members::member_file_by_id(&owner_path, owner_member).unwrap();
        let card = handle.peers().contact_card_signed().unwrap();
        owner_row.identity_wrap_pubkey = Some(card.card.identity_wrap_pubkey.clone());
        crate::vault::members::write_member(&owner_path, &owner_row).unwrap();

        // Two collections: one gets granted, one gets denied.
        let sgk = handle.unlocked().sgk().expect("sgk in test").clone();
        let work = crate::vault::collections::create_collection(&owner_path, &sgk, "Work").unwrap();
        let finance =
            crate::vault::collections::create_collection(&owner_path, &sgk, "Finance").unwrap();

        // Standard join ceremony: the asker is a live Editor member.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        let joiner_member = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // Joiner pulls everything (collections + membership), unlocks,
        // and submits TWO sealed asks (Work to be granted, Finance to be
        // denied). One unlock, one ship commit: an unlock between commits
        // can dirty git-tracked files via the plaintext-activity
        // migration, and an Editor cannot commit those.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        let req_id = joiner
            .spaces_mut()
            .collection_access_request(
                work.id,
                crate::vault::collections::CollectionAccess::Read,
                "need the servers",
            )
            .unwrap();
        let req_denied = joiner
            .spaces_mut()
            .collection_access_request(
                finance.id,
                crate::vault::collections::CollectionAccess::Read,
                "",
            )
            .unwrap();
        assert_eq!(joiner.spaces().my_access_requests().unwrap().len(), 2);

        // Ship the ask; the owner pulls and reads the inbox.
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;
        drop(joiner);
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j_signed
            .commit_all(&repo_j, "access requests")
            .unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();

        let (rows, malformed) = handle.spaces().access_requests_inbox().unwrap();
        assert_eq!(malformed, 0);
        assert_eq!(rows.len(), 2);
        let work_ask = rows.iter().find(|r| r.request_id == req_id).unwrap();
        assert_eq!(work_ask.requester_member_id, joiner_member);
        assert_eq!(work_ask.collection_name.as_deref(), Some("Work"));
        assert_eq!(work_ask.note, "need the servers");
        assert!(
            rows.iter()
                .any(|r| r.request_id == req_denied
                    && r.collection_name.as_deref() == Some("Finance"))
        );

        // Approve with an access override (asked read, granted write).
        let granted = handle
            .spaces_mut()
            .approve_access_request(
                joiner_member,
                req_id,
                Some(crate::vault::collections::CollectionAccess::Write),
                None,
            )
            .unwrap();
        assert_eq!(granted.collection_name.as_deref(), Some("Work"));
        // The request is consumed: double-approve is a refusal.
        assert!(
            handle
                .spaces_mut()
                .approve_access_request(joiner_member, req_id, None, None)
                .is_err()
        );
        // The deny leg: the second ask dies by denial, no grant issued.
        handle
            .spaces_mut()
            .deny_access_request(joiner_member, req_denied)
            .unwrap();
        // Double-deny is a refusal (the file is consumed).
        assert!(
            handle
                .spaces_mut()
                .deny_access_request(joiner_member, req_denied)
                .is_err()
        );
        engine_o.commit_all(&repo_o, "decide requests").unwrap();

        // Joiner pulls the decisions: no pending asks, the grant visible
        // (write, the admin's override), the denied collection untouched,
        // and the approval minted their per-member CK wrap.
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert!(joiner.spaces().my_access_requests().unwrap().is_empty());
        let listed = joiner.spaces().collections_list().unwrap();
        let work_row = listed.iter().find(|(id, _, _)| *id == work.id).unwrap();
        assert!(work_row.2.iter().any(|g| {
            g.target.member_id() == Some(joiner_member)
                && g.access == crate::vault::collections::CollectionAccess::Write
        }));
        let finance_row = listed.iter().find(|(id, _, _)| *id == finance.id).unwrap();
        assert!(finance_row.2.is_empty());
        let joiner_ident = joiner.identity().unwrap();
        let joiner_hybrid = joiner_ident.hybrid_wrapping_secret_bytes();
        let via_wrap = crate::vault::collections::open_grant_wrap_with_hybrid(
            &joiner_path,
            &work.id,
            &joiner_member,
            joiner_ident.wrapping_secret(),
            Some(&joiner_hybrid[..]),
        )
        .unwrap();
        let cks = crate::vault::collections::collect_content_keys(
            &joiner_path,
            joiner.unlocked().sgk().expect("sgk"),
        )
        .unwrap();
        let (_, ck) = cks.iter().find(|(id, _)| *id == work.id).unwrap();
        assert_eq!(via_wrap.as_ref(), ck.as_ref());

        // Activity log: one grant, one denial, in order.
        let events = handle.spaces().share_events(50).unwrap();
        let kinds: Vec<_> = events.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&crate::vault::events::ShareEventKind::AccessGranted));
        assert!(kinds.contains(&crate::vault::events::ShareEventKind::AccessDenied));
        let grant_idx = kinds
            .iter()
            .position(|k| *k == crate::vault::events::ShareEventKind::AccessGranted)
            .unwrap();
        let deny_idx = kinds
            .iter()
            .position(|k| *k == crate::vault::events::ShareEventKind::AccessDenied)
            .unwrap();
        assert!(grant_idx < deny_idx);
        assert!(events[grant_idx].detail.contains("MemberDevice"));
    }

    /// S1a-4: identity rotation is visible and triggers the trust reset.
    /// The joiner rotates their identity; the member record carries the
    /// new pubkey + rotation timestamp, and the owner's address book
    /// entry for the OLD identity downgrades to Channel on reconcile.
    #[test]
    fn member_identity_rotation_resets_trust() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();

        // Genesis: owner member record carries the creation identity vk.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();

        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let joiner_old_identity = intro
            .contact_card
            .as_ref()
            .unwrap()
            .card
            .identity_signing_pubkey
            .clone();

        let trust = handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        assert_eq!(trust, crate::vault::contacts::ContactTrust::Channel);
        handle
            .peers_mut()
            .contacts_mark_verified(&joiner_old_identity)
            .unwrap();
        handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // Joiner pulls approval, unlocks, rotates their identity.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        let old_identity_vk = joiner.identity().unwrap().signing_key().verifying_key();
        assert_eq!(
            hex::encode(old_identity_vk.as_bytes()),
            joiner_old_identity,
            "member record identity must match the introduced card"
        );
        joiner.keys_mut().rotate_identity().unwrap();
        let new_identity_vk = hex::encode(
            joiner
                .identity()
                .unwrap()
                .signing_key()
                .verifying_key()
                .as_bytes(),
        );
        assert_ne!(new_identity_vk, joiner_old_identity);

        // Rotation ships via sync; the owner reconciles on next sync:
        // the joiner's stale Verified contact drops to Channel.
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;
        drop(joiner);
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j_signed
            .commit_all(&repo_j, "identity rotation")
            .unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        let downgraded = handle
            .spaces_mut()
            .reconcile_stale_member_contacts()
            .unwrap();
        assert_eq!(
            downgraded,
            vec![joiner_old_identity],
            "stale Verified contact must downgrade to Channel"
        );

        // The member record carries the NEW identity pubkey.
        let mut found: Option<crate::vault::members::MemberFile> = None;
        for entry in std::fs::read_dir(owner_path.join("meta/members"))
            .unwrap()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.ends_with(".json") {
                continue;
            }
            if let Ok(record) = serde_json::from_str::<crate::vault::members::MemberFile>(
                &std::fs::read_to_string(entry.path()).unwrap(),
            ) && record.identity_signing_pubkey.as_deref() == Some(new_identity_vk.as_str())
            {
                found = Some(record);
                break;
            }
        }
        let member_record = found.expect("member record must carry the rotated identity");
        assert!(member_record.identity_rotated_at.is_some());
    }

    // ── S1a-5: member reset (§5.F-8 / scenario L) ──

    /// "Tablet died AND the recovery phrase is gone": the admin
    /// tombstones the member row and mints a reset invite bound to a
    /// fresh successor row. The old device's stale-clone commits are
    /// refused at pull (sticky tombstone), the old contact entry drops
    /// to Channel, and the member rejoins through the normal ceremony
    /// into the successor row. Entries are preserved.
    #[test]
    fn member_reset_reissues_identity_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();

        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let old_identity = intro
            .contact_card
            .as_ref()
            .unwrap()
            .card
            .identity_signing_pubkey
            .clone();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(&old_identity)
            .unwrap();
        let old_member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        // The member pulls the approval and unlocks: alive and working.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();

        // S1a-5 review: the manage-members gate must actually resolve
        // roles on strict vaults — an Editor cannot mint invites,
        // approve joins, or reset members.
        assert!(
            joiner
                .spaces_mut()
                .invite_create(crate::vault::members::MemberRole::Viewer, None)
                .is_err()
        );
        assert!(
            joiner
                .spaces_mut()
                .member_reset(old_member_id, None)
                .is_err()
        );

        // Gates: unknown reset and self reset refuse; the OWNER row is
        // now resettable by an admin (S13) but the owner resetting their
        // own row is still the self guard.
        assert!(
            handle
                .spaces_mut()
                .member_reset(uuid::Uuid::new_v4(), None)
                .is_err()
        );
        let (successor_id, reset_code) = handle
            .spaces_mut()
            .member_reset(old_member_id, None)
            .unwrap();
        // Double reset refused.
        assert!(
            handle
                .spaces_mut()
                .member_reset(old_member_id, None)
                .is_err()
        );
        // S1b-1: the reset landed in the activity log.
        assert_eq!(
            handle
                .spaces()
                .share_events(50)
                .unwrap()
                .last()
                .unwrap()
                .kind,
            crate::vault::events::ShareEventKind::MemberReset
        );

        // The tombstone ships: old row dead, successor row waiting.
        engine_o.commit_all(&repo_o, "member reset").unwrap();
        let old_row = crate::vault::members::member_file_by_id(&owner_path, old_member_id).unwrap();
        {
            let reset = old_row.reset.as_ref().unwrap();
            assert_eq!(reset.successor, successor_id);
            let successor =
                crate::vault::members::member_file_by_id(&owner_path, reset.successor).unwrap();
            assert_eq!(successor.display_name, old_row.display_name);
            assert_eq!(successor.role, old_row.role);
            assert_eq!(
                successor.trust,
                crate::vault::members::TrustLevel::Channel,
                "successor starts at Channel: re-verification required"
            );
            assert!(successor.identity_signing_pubkey.is_none());
            assert_eq!(
                old_row.identity_signing_pubkey, None,
                "tombstone clears the current identity"
            );
            assert_eq!(
                old_row.identity_signing_pubkey_previous.as_deref(),
                Some(old_identity.as_str()),
                "tombstone parks the dead key in previous so contacts reset"
            );
        }
        assert_ne!(successor_id, old_member_id);

        // The OLD device goes rogue: it edits a cipher from its stale
        // clone and pushes. Every honest client must refuse the pull —
        // the tombstone from local history sticks through the walk even
        // though the rogue commit's own ancestry predates the reset.
        joiner
            .ciphers_mut()
            .add_cipher(&crate::types::CipherInput {
                name: "rogue-after-reset".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                archived: false,
                tags: vec![],
                attachments: vec![],
            })
            .unwrap();
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;
        drop(joiner);
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j_signed
            .commit_all(&repo_j, "rogue edit after reset")
            .unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        let head_before = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        let rogue_err = engine_o
            .pull(&repo_o, "joiner")
            .expect_err("the tombstoned member's rogue commit must be refused");
        assert!(
            rogue_err.to_string().to_lowercase().contains("policy"),
            "refusal must be the policy denial, got: {rogue_err}"
        );
        let head_after = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_before, head_after, "HEAD must not move on refusal");

        // Trust reset: the dead identity's contact entry drops to Channel.
        let downgraded = handle
            .spaces_mut()
            .reconcile_stale_member_contacts()
            .unwrap();
        assert_eq!(downgraded, vec![old_identity]);

        // Re-join: a fresh device uses the reset invite; the approval
        // binds the successor row (admin-fixed name/role, fresh identity).
        let joiner2_path = temp.path().join("joiner2");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner2_path).unwrap();
        let intro2_code = crate::vault::members::create_introduction(
            &joiner2_path,
            &reset_code,
            "member-pass2",
            "MemberDevice2",
        )
        .unwrap();
        let intro2 = crate::vault::members::Introduction::decode(&intro2_code).unwrap();
        let new_identity = intro2
            .contact_card
            .as_ref()
            .unwrap()
            .card
            .identity_signing_pubkey
            .clone();

        // S1a-5 review: an invite whose role disagrees with the
        // admin-fixed successor row is refused (stale/tampered invite),
        // and the invite is consumed by the refusal.
        let invite_path = owner_path.join("meta/invites").join(format!(
            "{}.json",
            crate::vault::members::Introduction::decode(&intro2_code)
                .unwrap()
                .invite_id
        ));
        let invite_json = std::fs::read_to_string(&invite_path).unwrap();
        let mut invite_val: serde_json::Value = serde_json::from_str(&invite_json).unwrap();
        invite_val["role"] = serde_json::json!("viewer");
        std::fs::write(
            &invite_path,
            serde_json::to_string_pretty(&invite_val).unwrap(),
        )
        .unwrap();
        let mismatch = handle.spaces_mut().approve_join(&intro2_code).unwrap_err();
        assert!(
            mismatch.to_string().contains("does not match"),
            "expected role-mismatch refusal, got: {mismatch}"
        );
        // The refusal ran pre-consume: restore the role and the invite
        // still works.
        invite_val["role"] = serde_json::json!("editor");
        std::fs::write(
            &invite_path,
            serde_json::to_string_pretty(&invite_val).unwrap(),
        )
        .unwrap();
        let bound = handle.spaces_mut().approve_join(&intro2_code).unwrap();
        assert_eq!(bound, successor_id, "approval must bind the successor row");
        engine_o.commit_all(&repo_o, "approve reset join").unwrap();
        let successor_row =
            crate::vault::members::member_file_by_id(&owner_path, successor_id).unwrap();
        assert_eq!(
            successor_row.identity_signing_pubkey.as_deref(),
            Some(new_identity.as_str())
        );

        // The new device pulls the approval, unlocks with its OWN
        // password, edits a cipher, and the owner accepts the pull.
        let engine_j2 = crate::sync::engine::SyncEngine::new(&joiner2_path, "joiner2", None);
        let repo_j2 = engine_j2.open_repo().unwrap();
        engine_j2.pull(&repo_j2, "origin").unwrap();
        let mut joiner2 = VaultHandle::open(&joiner2_path).unwrap();
        joiner2.unlock("member-pass2").unwrap();
        joiner2
            .ciphers_mut()
            .add_cipher(&crate::types::CipherInput {
                name: "after-reset-entry".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                archived: false,
                tags: vec![],
                attachments: vec![],
            })
            .unwrap();
        let j2_seal = joiner2.devkey_seal();
        let j2_device = joiner2.device_id;
        drop(joiner2);
        let engine_j2_signed = crate::sync::engine::SyncEngine::new(
            &joiner2_path,
            &j2_device.to_string(),
            j2_seal.as_deref(),
        );
        engine_j2_signed
            .commit_all(&repo_j2, "member rejoined")
            .unwrap();
        repo_o
            .remote("joiner2", joiner2_path.to_str().unwrap())
            .unwrap();
        engine_o
            .pull(&repo_o, "joiner2")
            .expect("the successor member's commits must be accepted");
    }

    // ── S1a-6: batch removal + offboarding (§4.2, scenario J) ──

    /// Departure/eviction: the admin removes a member in one batch call.
    /// The row is tombstoned (terminal), the device seat is struck from
    /// the registry, the keywrap is deleted, the Root Key rotates once
    /// (survivors re-keyed via P3 staging), the contact dial resets, the
    /// removed device can no longer unlock, and its stale commits are
    /// refused. Entries are preserved across the rotation.
    #[test]
    fn member_removal_offboards_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let owner_member_id = crate::vault::members::owner_member_id(&owner_path).unwrap();

        let cipher_id = {
            let input = crate::types::CipherInput {
                name: "pre-removal-entry".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                archived: false,
                tags: vec![],
                attachments: vec![],
            };
            handle.ciphers_mut().add_cipher(&input).unwrap()
        };

        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();

        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        let old_identity = intro
            .contact_card
            .as_ref()
            .unwrap()
            .card
            .identity_signing_pubkey
            .clone();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(&old_identity)
            .unwrap();
        let old_member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        let joiner_device = joiner.device_id;

        // Two more members: C joins the batch removal, D survives it
        // (proves survivor re-key adoption + unlock after the rotation).
        let mut members = vec![old_member_id];
        let mut identities = vec![old_identity.clone()];
        let mut member_devices = vec![joiner_device];
        for name in ["MemberC", "MemberD"] {
            let code_n = handle
                .spaces_mut()
                .invite_create(crate::vault::members::MemberRole::Editor, None)
                .unwrap();
            engine_o.commit_all(&repo_o, "invite").unwrap();
            let path_n = temp.path().join(name.to_lowercase());
            git2::Repository::clone(owner_path.to_str().unwrap(), &path_n).unwrap();
            let intro_n = crate::vault::members::create_introduction(
                &path_n,
                &code_n,
                &format!("pass-{name}"),
                name,
            )
            .unwrap();
            let decoded = crate::vault::members::Introduction::decode(&intro_n).unwrap();
            identities.push(
                decoded
                    .contact_card
                    .as_ref()
                    .unwrap()
                    .card
                    .identity_signing_pubkey
                    .clone(),
            );
            handle.peers_mut().contacts_import_intro(&intro_n).unwrap();
            handle
                .peers_mut()
                .contacts_mark_verified(identities.last().unwrap())
                .unwrap();
            let id_n = handle.spaces_mut().approve_join(&intro_n).unwrap();
            members.push(id_n);
            // The approval ships the keywrap: commit BEFORE the member
            // pulls, or their unlock finds no keywrap on their clone.
            engine_o.commit_all(&repo_o, "approve join").unwrap();
            let engine_n =
                crate::sync::engine::SyncEngine::new(&path_n, &name.to_lowercase(), None);
            let repo_n = engine_n.open_repo().unwrap();
            engine_n.pull(&repo_n, "origin").unwrap();
            let mut handle_n = VaultHandle::open(&path_n).unwrap();
            handle_n.unlock(&format!("pass-{name}")).unwrap();
            member_devices.push(handle_n.device_id);
        }
        let member_c = members[1];
        let d_path = temp.path().join("memberd");
        engine_o.commit_all(&repo_o, "members joined").unwrap();

        // Gates: Editor cannot remove; empty batch, owner row, unknown
        // member, duplicate entries all refused.
        assert!(
            joiner
                .spaces_mut()
                .member_remove(&[owner_member_id])
                .is_err()
        );
        assert!(handle.spaces_mut().member_remove(&[]).is_err());
        assert!(
            handle
                .spaces_mut()
                .member_remove(&[owner_member_id])
                .is_err()
        );
        assert!(
            handle
                .spaces_mut()
                .member_remove(&[uuid::Uuid::new_v4()])
                .is_err()
        );
        let unknown = uuid::Uuid::new_v4();
        assert!(
            handle
                .spaces_mut()
                .member_remove(&[unknown, unknown])
                .is_err()
        );

        // Offboard A + C in one batch call.
        let report = handle
            .spaces_mut()
            .member_remove(&[old_member_id, member_c])
            .unwrap();
        assert_eq!(report.removed_members, vec![old_member_id, member_c]);
        // Double removal + re-removal refused.
        assert!(handle.spaces_mut().member_remove(&[old_member_id]).is_err());
        assert!(handle.spaces_mut().member_remove(&[unknown]).is_err());
        assert!(
            report.removed_devices.contains(&joiner_device)
                && report.removed_devices.contains(&member_devices[1]),
            "both removed members' device seats must be struck"
        );
        assert!(
            !report.removed_devices.contains(&member_devices[2]),
            "the survivor's seat must be untouched"
        );

        // Row tombstoned: terminal marker, identity cleared, dead key
        // parked in previous for the contact reset.
        let row = crate::vault::members::member_file_by_id(&owner_path, old_member_id).unwrap();
        assert!(row.removed.is_some());
        assert_eq!(row.identity_signing_pubkey, None);
        assert_eq!(
            row.identity_signing_pubkey_previous.as_deref(),
            Some(old_identity.as_str())
        );

        // Seat revoked everywhere: registry, keywrap.
        assert!(!handle.device_manager.registry.is_enrolled(&joiner_device));
        assert!(
            !owner_path
                .join(format!("meta/keywrap/{joiner_device}.json"))
                .exists()
        );

        // Entries preserved across the offboarding rotation.
        let read = handle.ciphers().get_cipher(cipher_id).unwrap();
        match read {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "pre-removal-entry")
            }
            CipherRead::Locked(_) => {
                panic!("owner vault must stay unlocked through the rotation")
            }
        }

        engine_o.commit_all(&repo_o, "remove members").unwrap();

        // Contact dial reset for BOTH removed members (walk order is not
        // deterministic — compare as sets). The survivor's Channel entry
        // never downgrades.
        let mut downgraded = handle
            .spaces_mut()
            .reconcile_stale_member_contacts()
            .unwrap();
        downgraded.sort();
        let mut expected = vec![identities[0].clone(), identities[1].clone()];
        expected.sort();
        assert_eq!(downgraded, expected, "both dead identities must reset");

        // The removed members' devices sync the removal (admin-signed)
        // and then can no longer unlock: keywrap gone, epoch moved.
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner_after = VaultHandle::open(&joiner_path).unwrap();
        assert!(joiner_after.unlock("member-pass").is_err());

        // The SURVIVOR's device pulls the removal and unlocks with its
        // own password: the P3 re-key staged its new keywrap before the
        // rotation committed, and its member canary is unaffected.
        let engine_d = crate::sync::engine::SyncEngine::new(&d_path, "memberd", None);
        let repo_d = engine_d.open_repo().unwrap();
        engine_d.pull(&repo_d, "origin").unwrap();
        let mut survivor = VaultHandle::open(&d_path).unwrap();
        survivor.unlock("pass-MemberD").unwrap();

        // Stale-clone rogue commit: refused at the honest client.
        let joiner_seal = joiner.devkey_seal();
        drop(joiner);
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j_signed
            .commit_all_unfiltered(&repo_j, "edit after removal")
            .unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        let head_before = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        // Refusal layer note: removal strikes the device from the
        // REGISTRY, so the rogue commit usually dies at signature
        // attribution (signer not in roster) before the sticky tombstone
        // policy denial can fire. Either layer is a valid refusal; the
        // reset test covers the policy-denial layer with the registry
        // left intact.
        let rogue_err = engine_o
            .pull(&repo_o, "joiner")
            .expect_err("the removed member's commit must be refused");
        let rogue_err = rogue_err.to_string().to_lowercase();
        assert!(
            rogue_err.contains("policy") || rogue_err.contains("signature"),
            "refusal must be policy or roster-layer, got: {rogue_err}"
        );
        let head_after = repo_o.head().unwrap().peel_to_commit().unwrap().id();
        assert_eq!(head_before, head_after, "HEAD must not move on refusal");

        // Owner still healthy after the rotation: another cipher lands.
        handle
            .ciphers_mut()
            .add_cipher(&crate::types::CipherInput {
                name: "post-removal-entry".into(),
                folder_id: None,
                collection_id: None,
                kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                archived: false,
                tags: vec![],
                attachments: vec![],
            })
            .unwrap();
        engine_o.commit_all(&repo_o, "owner continues").unwrap();
    }

    // ── S1a-7: ownership transfer (§4.2, first-class action) ──

    /// Ownership transfer is a role change on TWO member records in one
    /// commit: the old owner is demoted (kept as Admin), the successor is
    /// promoted with SelfTrust, and exactly one Owner row exists before
    /// and after. Only the OWNER can transfer; a tombstoned successor is
    /// refused; the demoted old owner cannot transfer until ownership
    /// comes back.
    #[test]
    fn ownership_transfer_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let old_owner_id = crate::vault::members::owner_member_id(&owner_path).unwrap();

        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Join one successor (C) and one throwaway member (D, removed to
        // prove the tombstoned-target gate).
        let mut members = Vec::new();
        for (name, pass) in [("MemberC", "pass-C"), ("MemberD", "pass-D")] {
            let code_n = handle
                .spaces_mut()
                .invite_create(crate::vault::members::MemberRole::Editor, None)
                .unwrap();
            engine_o.commit_all(&repo_o, "invite").unwrap();
            let path_n = temp.path().join(name.to_lowercase());
            git2::Repository::clone(owner_path.to_str().unwrap(), &path_n).unwrap();
            let intro_n =
                crate::vault::members::create_introduction(&path_n, &code_n, pass, name).unwrap();
            let id_n = handle.spaces_mut().approve_join(&intro_n).unwrap();
            members.push((id_n, path_n.clone(), pass));
            engine_o.commit_all(&repo_o, "approve join").unwrap();
            // Each member pulls their approval before unlocking: the
            // keywrap ships in the approve commit.
            let engine_n =
                crate::sync::engine::SyncEngine::new(&path_n, &name.to_lowercase(), None);
            let repo_n = engine_n.open_repo().unwrap();
            engine_n.pull(&repo_n, "origin").unwrap();
            let mut handle_n = VaultHandle::open(&path_n).unwrap();
            handle_n.unlock(pass).unwrap();
        }
        let (member_c_id, c_path, c_pass) = members[0].clone();
        let member_d_id = members[1].0;

        // Gates: unknown target, self-target, non-owner actor, tombstoned
        // target, locked handle, Owner-role invites unmintable.
        assert!(
            handle
                .spaces_mut()
                .transfer_ownership(uuid::Uuid::new_v4())
                .is_err()
        );
        assert!(
            handle
                .spaces_mut()
                .transfer_ownership(old_owner_id)
                .is_err()
        );
        let mut c_handle = VaultHandle::open(&c_path).unwrap();
        c_handle.unlock(c_pass).unwrap();
        assert!(
            c_handle
                .spaces_mut()
                .transfer_ownership(old_owner_id)
                .is_err()
        );
        handle.spaces_mut().member_remove(&[member_d_id]).unwrap();
        assert!(handle.spaces_mut().transfer_ownership(member_d_id).is_err());
        let mut locked = VaultHandle::open(&owner_path).unwrap();
        assert!(locked.spaces_mut().transfer_ownership(member_c_id).is_err());
        assert!(
            handle
                .spaces_mut()
                .invite_create(crate::vault::members::MemberRole::Owner, None)
                .is_err()
        );

        // The transfer: old owner demoted to Admin, successor promoted
        // with SelfTrust, exactly one Owner row.
        handle.spaces_mut().transfer_ownership(member_c_id).unwrap();
        assert_eq!(
            crate::vault::members::owner_member_id(&owner_path),
            Some(member_c_id),
            "exactly one Owner row, and it is the successor"
        );
        let old_row = crate::vault::members::member_file_by_id(&owner_path, old_owner_id).unwrap();
        assert_eq!(old_row.role, crate::vault::members::MemberRole::Admin);
        let new_row = crate::vault::members::member_file_by_id(&owner_path, member_c_id).unwrap();
        assert_eq!(new_row.role, crate::vault::members::MemberRole::Owner);
        assert_eq!(new_row.trust, crate::vault::members::TrustLevel::SelfTrust);
        // S1b-1: the transfer landed in the activity log.
        assert_eq!(
            handle
                .spaces()
                .share_events(50)
                .unwrap()
                .last()
                .unwrap()
                .kind,
            crate::vault::events::ShareEventKind::OwnershipTransferred
        );

        // The demoted old owner cannot transfer (disk-backed role), and
        // an Admin cannot remove the new Owner row.
        assert!(handle.spaces_mut().transfer_ownership(member_c_id).is_err());
        assert!(handle.spaces_mut().member_remove(&[member_c_id]).is_err());

        engine_o.commit_all(&repo_o, "transfer ownership").unwrap();

        // The new owner pulls, unlocks, and transfers back — the gate
        // follows the records, not the device. Commits from C's device
        // need the device signing key (per-engine signing, S1a-4 rule).
        let c_seal = c_handle.devkey_seal();
        let c_device = c_handle.device_id;
        let engine_c = crate::sync::engine::SyncEngine::new(&c_path, "memberc", None);
        let repo_c = engine_c.open_repo().unwrap();
        engine_c.pull(&repo_c, "origin").unwrap();
        drop(repo_c);
        // The pull carried the removal rotation: this handle's root is
        // stale until re-unlock (P3 adoption runs at unlock, exactly as
        // production devices re-lock and re-unlock).
        drop(c_handle);
        let mut c_handle = VaultHandle::open(&c_path).unwrap();
        c_handle.unlock(c_pass).unwrap();
        c_handle
            .spaces_mut()
            .transfer_ownership(old_owner_id)
            .unwrap();
        assert_eq!(
            crate::vault::members::owner_member_id(&c_path),
            Some(old_owner_id),
            "flip-back restores the single Owner invariant"
        );
        drop(c_handle);
        let engine_c_signed =
            crate::sync::engine::SyncEngine::new(&c_path, &c_device.to_string(), c_seal.as_deref());
        let repo_c = engine_c_signed.open_repo().unwrap();
        engine_c_signed
            .commit_all(&repo_c, "transfer back")
            .unwrap();

        // The old owner pulls the flip-back and is Owner again.
        repo_o.remote("c", c_path.to_str().unwrap()).unwrap();
        engine_o.pull(&repo_o, "c").unwrap();
        assert_eq!(
            crate::vault::members::owner_member_id(&owner_path),
            Some(old_owner_id)
        );

        // A RESET-tombstoned row is also refused as a successor (D above
        // covered the removal tombstone).
        handle.spaces_mut().member_reset(member_c_id, None).unwrap();
        assert!(handle.spaces_mut().transfer_ownership(member_c_id).is_err());
    }

    // ── S1a-8: repo-backed join queue ──

    /// The intro handoff becomes repo state: the admin stages received
    /// introductions into meta/requests/, lists them (secret check,
    /// malformed skipped + counted), approves through the STANDARD
    /// verification path (request consumed only on success), denies the
    /// rest. Unbound devices are refused queue access; a wrong-secret
    /// request lists as suspect and fails approval without being
    /// consumed; an elevated-gate refusal also leaves the request
    /// queued for retry.
    #[test]
    fn join_queue_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Editor invite + introduction (the code travels out-of-band).
        let code1 = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro1 = crate::vault::members::create_introduction(
            &joiner_path,
            &code1,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();

        // Empty queue before staging.
        assert_eq!(handle.spaces().join_queue_list().unwrap(), (Vec::new(), 0));

        // Stage + verify the queue entry (secret matches the live
        // invite).
        let req1 = handle.spaces_mut().join_queue_submit(&intro1).unwrap();
        let (queued, malformed) = handle.spaces().join_queue_list().unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(malformed, 0);
        assert_eq!(queued[0].req_id, req1);
        assert!(queued[0].secret_ok);
        assert_eq!(queued[0].display_name, "MemberDevice");

        // Unbound devices have no queue access (fail-closed member gate).
        let joiner = VaultHandle::open(&joiner_path).unwrap();
        assert!(joiner.spaces().join_queue_list().is_err());

        // Malformed files in the requests dir are inert + counted. Non-
        // UUID stems and oversized blobs count too (review: non-UUID
        // stems used to collapse onto Uuid::nil() as unmanageable queue
        // entries; oversized blobs were read into memory unchecked).
        let req_dir = owner_path.join("meta/requests");
        std::fs::write(
            req_dir.join("deadbeef-0000-0000-0000-000000000000.json"),
            "{junk",
        )
        .unwrap();
        std::fs::write(req_dir.join("notauuid.json"), "{junk").unwrap();
        std::fs::write(
            req_dir.join(format!("{}.json", uuid::Uuid::new_v4())),
            "x".repeat(65_537),
        )
        .unwrap();
        let (_, malformed) = handle.spaces().join_queue_list().unwrap();
        assert_eq!(malformed, 3);

        // Newline display names are refused at APPROVAL too (the direct
        // path bypasses staging), before any mutation.
        let mut nl_intro = crate::vault::members::Introduction::decode(&intro1).unwrap();
        nl_intro.display_name = "bad\nname".into();
        assert!(
            handle
                .spaces_mut()
                .approve_join(&nl_intro.encode().unwrap())
                .is_err()
        );

        // Approve through the queue: full standard verification, request
        // consumed on success.
        let member_id = handle.spaces_mut().approve_queued_join(req1).unwrap();
        engine_o.commit_all(&repo_o, "approve queued join").unwrap();
        // The junk files stay (inert; purge-malformed is UI scope).
        assert_eq!(handle.spaces().join_queue_list().unwrap(), (Vec::new(), 3));

        // The approved member is a real member: pulls, unlocks.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        assert_eq!(
            crate::vault::members::member_id_for_device(&owner_path, joiner.device_id),
            Some(member_id)
        );

        // Wrong-secret request: lists as suspect, approval fails, request
        // stays queued.
        let mut bad = crate::vault::members::Introduction::decode(&intro1).unwrap();
        bad.secret = "deadbeef".into();
        let req_bad = handle
            .spaces_mut()
            .join_queue_submit(&bad.encode().unwrap())
            .unwrap();
        let (queued, _) = handle.spaces().join_queue_list().unwrap();
        let bad_entry = queued.iter().find(|q| q.req_id == req_bad).unwrap();
        assert!(!bad_entry.secret_ok, "tampered secret must flag suspect");
        assert!(handle.spaces_mut().approve_queued_join(req_bad).is_err());
        assert!(
            !handle.spaces().join_queue_list().unwrap().0.is_empty(),
            "refused request stays queued"
        );
        handle.spaces_mut().deny_queued_join(req_bad).unwrap();

        // Elevated gate through the queue: an Admin invite without a
        // verified card refuses, and the request stays queued for retry.
        let code3 = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Admin, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite 3").unwrap();
        let joiner3_path = temp.path().join("joiner3");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner3_path).unwrap();
        let intro3 = crate::vault::members::create_introduction(
            &joiner3_path,
            &code3,
            "member-pass3",
            "MemberDevice3",
        )
        .unwrap();
        let req3 = handle.spaces_mut().join_queue_submit(&intro3).unwrap();
        assert!(handle.spaces_mut().approve_queued_join(req3).is_err());
        assert!(
            !handle.spaces().join_queue_list().unwrap().0.is_empty(),
            "elevated-gate refusal leaves the request queued"
        );
        handle.spaces_mut().deny_queued_join(req3).unwrap();
        assert_eq!(handle.spaces().join_queue_list().unwrap(), (Vec::new(), 3));
    }

    // ── S1b-1: sharing activity log (detect + notify + viewer) ──

    /// Every member primitive emits a human-sentence event into the
    /// encrypted, rotation-covered log; the local refusal log records
    /// commits THIS client refused; the log survives the offboarding
    /// rotation (re-encrypted under the new events key).
    #[test]
    fn share_events_activity_end_to_end() {
        let temp = tempfile::tempdir().unwrap();
        let owner_path = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner_path, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner_path,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();

        // Empty log at genesis.
        assert!(handle.spaces().share_events(50).unwrap().is_empty());

        // Join a member: MemberJoined lands.
        let code = handle
            .spaces_mut()
            .invite_create(crate::vault::members::MemberRole::Editor, None)
            .unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();
        let joiner_path = temp.path().join("joiner");
        git2::Repository::clone(owner_path.to_str().unwrap(), &joiner_path).unwrap();
        let intro_code = crate::vault::members::create_introduction(
            &joiner_path,
            &code,
            "member-pass",
            "MemberDevice",
        )
        .unwrap();
        handle
            .peers_mut()
            .contacts_import_intro(&intro_code)
            .unwrap();
        let intro = crate::vault::members::Introduction::decode(&intro_code).unwrap();
        handle
            .peers_mut()
            .contacts_mark_verified(
                &intro
                    .contact_card
                    .as_ref()
                    .unwrap()
                    .card
                    .identity_signing_pubkey,
            )
            .unwrap();
        let old_member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        engine_o.commit_all(&repo_o, "approve join").unwrap();

        let events = handle.spaces().share_events(50).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].kind,
            crate::vault::events::ShareEventKind::MemberJoined
        );
        assert!(events[0].detail.contains("MemberDevice"));
        assert!(events[0].detail.contains("editor"));

        // The member pulls, unlocks, rotates: IdentityRotated lands on
        // the MEMBER device's local log.
        let engine_j = crate::sync::engine::SyncEngine::new(&joiner_path, "joiner", None);
        let repo_j = engine_j.open_repo().unwrap();
        engine_j.pull(&repo_j, "origin").unwrap();
        let mut joiner = VaultHandle::open(&joiner_path).unwrap();
        joiner.unlock("member-pass").unwrap();
        joiner.keys_mut().rotate_identity().unwrap();
        let joiner_events = joiner.spaces().share_events(50).unwrap();
        assert_eq!(
            joiner_events.last().unwrap().kind,
            crate::vault::events::ShareEventKind::IdentityRotated
        );

        // Owner pulls the rotation, reconciles: ContactTrustReset lands.
        let joiner_seal = joiner.devkey_seal();
        let joiner_device = joiner.device_id;
        drop(joiner);
        let engine_j_signed = crate::sync::engine::SyncEngine::new(
            &joiner_path,
            &joiner_device.to_string(),
            joiner_seal.as_deref(),
        );
        engine_j_signed
            .commit_all(&repo_j, "identity rotation")
            .unwrap();
        repo_o
            .remote("joiner", joiner_path.to_str().unwrap())
            .unwrap();
        engine_o.pull(&repo_o, "joiner").unwrap();
        let downgraded = handle
            .spaces_mut()
            .reconcile_stale_member_contacts()
            .unwrap();
        assert_eq!(downgraded.len(), 1);
        let events = handle.spaces().share_events(50).unwrap();
        assert_eq!(
            events.last().unwrap().kind,
            crate::vault::events::ShareEventKind::ContactTrustReset
        );

        // Removal: MemberRemoved + the offboarding rotation. The log
        // must stay readable under the NEW events key (rotation
        // coverage), and seq stays monotonic across the swap.
        handle.spaces_mut().member_remove(&[old_member_id]).unwrap();
        engine_o.commit_all(&repo_o, "remove member").unwrap();
        let events = handle.spaces().share_events(50).unwrap();
        let removed = events.last().unwrap();
        assert_eq!(
            removed.kind,
            crate::vault::events::ShareEventKind::MemberRemoved
        );
        assert!(removed.seq > events.first().unwrap().seq);

        // Rogue commit from the removed member's stale clone: refused at
        // pull, and the LOCAL refusal log records this client's
        // detection (detect + notify, S1b-1).
        engine_j_signed
            .commit_all_unfiltered(&repo_j, "edit after removal")
            .unwrap();
        assert!(engine_o.pull(&repo_o, "joiner").is_err());
        let refusals = handle.spaces().refusal_log(50);
        assert!(
            refusals.iter().any(|l| l.contains("refused commit")),
            "the refusal must be recorded locally, got: {refusals:?}"
        );
    }

    /// Compaction: the log folds its oldest entries beyond the cap.
    #[test]
    fn share_events_compaction_cap() {
        let temp = tempfile::tempdir().unwrap();
        let vault = temp.path().join("v");
        std::fs::create_dir_all(&vault).unwrap();
        let root = [9u8; 64];
        let vault_id = uuid::Uuid::new_v4();
        for i in 0..(crate::vault::events::MAX_SHARE_EVENTS + 5) {
            crate::vault::events::append(
                &vault,
                vault_id,
                &root,
                1,
                crate::vault::events::ShareEventKind::MemberJoined,
                format!("event {i}"),
            )
            .unwrap();
        }
        let events = crate::vault::events::load(&vault, vault_id, &root).unwrap();
        assert_eq!(events.len(), crate::vault::events::MAX_SHARE_EVENTS);
        assert_eq!(events.first().unwrap().seq, 6, "oldest five folded away");
        assert_eq!(
            events.last().unwrap().seq,
            crate::vault::events::MAX_SHARE_EVENTS as u64 + 5
        );

        // S1b-1 review: a log transplanted from another vault fails the
        // AAD binding check (fail closed) instead of decrypting garbage.
        let other_root = [8u8; 64];
        let other_dir = temp.path().join("other");
        std::fs::create_dir_all(other_dir.join("meta")).unwrap();
        let other_vault_id = uuid::Uuid::new_v4();
        crate::vault::events::append(
            &other_dir,
            other_vault_id,
            &other_root,
            1,
            crate::vault::events::ShareEventKind::MemberJoined,
            "foreign",
        )
        .unwrap();
        std::fs::copy(
            other_dir.join("meta/share-events.enc"),
            vault.join("meta/share-events.enc"),
        )
        .unwrap();
        let err = crate::vault::events::load(&vault, vault_id, &root)
            .expect_err("transplanted log must fail closed");
        assert!(
            err.to_string().contains("does not belong"),
            "expected the AAD binding refusal, got: {err}"
        );
    }

    // ── P3: keywrap distribution + rekey-txn adoption ──

    /// Enroll a second device the way a real two-device vault looks:
    /// registry entry, current-epoch keywrap file, and dev2's own local
    /// state (sealed private keys + local device-id file) so the vault
    /// can be re-opened AS dev2.
    fn enroll_second_device(
        handle: &mut VaultHandle,
        dir: &std::path::Path,
        password: &str,
    ) -> (uuid::Uuid, x25519_dalek::StaticSecret) {
        use sha2::Digest as _;
        let dev2_id = uuid::Uuid::new_v4();
        let dev2_ed = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let dev2_x = x25519_dalek::StaticSecret::random_from_rng(&mut rand::rng());
        let dev2_x_pub = x25519_dalek::PublicKey::from(&dev2_x);
        let dev2_hybrid_seed: [u8; 32] = sha2::Sha256::digest(dev2_x.to_bytes()).into();
        let dev2_hybrid_pub =
            crate::crypto::hpke_wrap::hybrid_public_from_seed(&dev2_hybrid_seed).unwrap();
        handle
            .device_manager
            .registry
            .enroll_with_hybrid_id(
                dev2_id,
                "device-2".into(),
                dev2_x_pub.to_bytes(),
                dev2_ed.verifying_key().to_bytes(),
                Some(&dev2_hybrid_pub),
                Some(handle.device_id),
            )
            .unwrap();
        if let Ok(mut ratchet) = crate::vault::pq_ratchet::PqRatchetState::load_or_default(dir)
            && ratchet.has_hybrid
        {
            ratchet.record_hybrid_device(dev2_id);
            let _ = ratchet.save(dir);
        }
        handle.sync_registry_from_device_manager();

        let root = handle.unlocked().root().expect("root in test").clone();
        crate::vault::keywrap::write_device_keywrap(
            dir,
            dev2_id,
            &root,
            &dev2_x_pub,
            Some(&dev2_hybrid_pub),
        )
        .unwrap();

        let kek = kdf::derive_kek(password, &handle.kdf_params).unwrap();
        let seal = hkdf_derive::derive_devkey_seal_key(&kek).unwrap();
        let inner = serde_json::json!({
            "x25519_private": hex::encode(dev2_x.to_bytes()),
            "ed25519_private": hex::encode(dev2_ed.to_bytes()),
            "hybrid_private": hex::encode(dev2_hybrid_seed),
        })
        .to_string();
        crate::vault::device_privkey::seal_file(
            &dir.join("meta/device-privkey.json"),
            &inner,
            &seal,
            Some(dev2_id),
        )
        .unwrap();
        crate::vault::device_privkey::write_device_id(dir, dev2_id).unwrap();
        (dev2_id, dev2_x)
    }

    /// Enroll a bare third device (registry + keywrap file only). It never
    /// unlocks in-process; it exists so a revocation leaves a survivor
    /// behind (revoking the second device would leave none).
    fn enroll_third_device(handle: &mut VaultHandle, dir: &std::path::Path) -> uuid::Uuid {
        use sha2::Digest as _;
        let dev3_id = uuid::Uuid::new_v4();
        let dev3_ed = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let dev3_x = x25519_dalek::StaticSecret::random_from_rng(&mut rand::rng());
        let dev3_x_pub = x25519_dalek::PublicKey::from(&dev3_x);
        let dev3_hybrid_seed: [u8; 32] = sha2::Sha256::digest(dev3_x.to_bytes()).into();
        let dev3_hybrid_pub =
            crate::crypto::hpke_wrap::hybrid_public_from_seed(&dev3_hybrid_seed).unwrap();
        handle
            .device_manager
            .registry
            .enroll_with_hybrid_id(
                dev3_id,
                "device-3".into(),
                dev3_x_pub.to_bytes(),
                dev3_ed.verifying_key().to_bytes(),
                Some(&dev3_hybrid_pub),
                Some(handle.device_id),
            )
            .unwrap();
        if let Ok(mut ratchet) = crate::vault::pq_ratchet::PqRatchetState::load_or_default(dir)
            && ratchet.has_hybrid
        {
            ratchet.record_hybrid_device(dev3_id);
            let _ = ratchet.save(dir);
        }
        handle.sync_registry_from_device_manager();
        let root = handle.unlocked().root().expect("root in test").clone();
        crate::vault::keywrap::write_device_keywrap(
            dir,
            dev3_id,
            &root,
            &dev3_x_pub,
            Some(&dev3_hybrid_pub),
        )
        .unwrap();
        dev3_id
    }

    // A survivor that pulls a repo rotated by another device must unlock
    // via the committed rekey transaction, keeping its OWN device id.
    // Pre-fix, the transaction had no consumer: the survivor's stale
    // keywrap failed the canary check and unlock either bricked (real
    // machines) or silently adopted another device's identity via the F1
    // heal (this shared-dir simulation).
    #[test]
    fn rekey_txn_adopted_on_survivor_unlock() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let (dev2_id, _dev2_x) = enroll_second_device(&mut handle, dir.path(), &password);
        let dev3_id = enroll_third_device(&mut handle, dir.path());

        let input = CipherInput {
            name: "Secret".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user".into()),
                password: Some("pass123".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let cipher_id = handle.ciphers_mut().add_cipher(&input).unwrap();

        let old_epoch = handle.unlocked().current_epoch;
        let result = handle.keys_mut().revoke_device_and_rekey(dev3_id).unwrap();
        let new_epoch = result.new_epoch;
        assert_ne!(new_epoch, old_epoch);

        // Revocation removed the target's keywrap; the survivor's is now
        // stale (still wraps the retired root key).
        assert!(
            !dir.path()
                .join(format!("meta/keywrap/{dev3_id}.json"))
                .exists()
        );
        assert!(
            dir.path()
                .join(format!("meta/keywrap/{dev2_id}.json"))
                .exists()
        );

        // The committed transaction carries a fresh wrap for the survivor.
        let txn_path = dir.path().join(format!("meta/rekey/{new_epoch}.txn"));
        assert!(
            txn_path.exists(),
            "rekey txn must be committed for survivors"
        );
        let tx: crate::keys::rotation::RekeyTransaction =
            serde_json::from_str(&std::fs::read_to_string(&txn_path).unwrap()).unwrap();
        assert_eq!(tx.new_epoch, new_epoch);
        assert!(tx.wrapped_root_keys.iter().any(|e| e.device_id == dev2_id));

        // Simulate the survivor pulling the rotated repo and unlocking.
        drop(handle);
        let mut survivor = VaultHandle::open(dir.path()).unwrap();
        assert_eq!(survivor.device_id, dev2_id);
        survivor.unlock(&password).unwrap();
        // Adoption must keep the survivor's OWN identity (pre-fix, the F1
        // heal silently re-targeted the unlock at the actor's device).
        assert_eq!(
            survivor.device_id, dev2_id,
            "unlock must not adopt another device's identity"
        );
        assert_eq!(survivor.unlocked().current_epoch, new_epoch);
        // Adoption persisted the survivor's keywrap for the fast path.
        assert!(
            dir.path()
                .join(format!("meta/keywrap/{dev2_id}.json"))
                .exists()
        );
        match survivor.ciphers().get_cipher(cipher_id).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Secret"),
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Fast path: subsequent unlock must succeed using the persisted
        // keywrap even if the rekey transaction file is removed.
        drop(survivor);
        std::fs::remove_file(&txn_path).unwrap();
        let mut survivor2 = VaultHandle::open(dir.path()).unwrap();
        assert_eq!(survivor2.device_id, dev2_id);
        survivor2.unlock(&password).unwrap();
        assert_eq!(survivor2.unlocked().current_epoch, new_epoch);
        match survivor2.ciphers().get_cipher(cipher_id).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Secret"),
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    // Routine rotation distributes fresh keywraps to every enrolled
    // device, not just the actor. Without this, a plain rotate_root_key
    // bricks every other device on next pull.
    #[test]
    fn rotate_root_key_distributes_keywraps_to_all_devices() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let (dev2_id, dev2_x) = enroll_second_device(&mut handle, dir.path(), &password);

        let old_epoch = handle.unlocked().current_epoch;
        handle.keys_mut().rotate_root_key().unwrap();
        let new_epoch = handle.unlocked().current_epoch;
        assert_eq!(new_epoch, old_epoch + 1);

        let kw_path = dir.path().join(format!("meta/keywrap/{dev2_id}.json"));
        assert!(
            kw_path.exists(),
            "rotation must write a keywrap for every enrolled device"
        );
        use sha2::Digest as _;
        let parsed =
            crate::vault::keywrap::parse_keywrap_json(&std::fs::read_to_string(&kw_path).unwrap())
                .unwrap();
        let dev2_hybrid_seed: [u8; 32] = sha2::Sha256::digest(dev2_x.to_bytes()).into();
        let unwrapped = crate::crypto::hpke_wrap::unwrap_for_recipient(
            parsed.suite,
            &parsed.ephemeral_public,
            &parsed.encrypted_key,
            &parsed.tag,
            &dev2_x,
            Some(&dev2_hybrid_seed[..]),
            "root-key-keywrap",
        )
        .unwrap();
        let expected = handle.unlocked().root().expect("root in test").as_bytes();
        assert_eq!(&unwrapped[..], &expected[..]);
    }

    // Adoption is fail-closed: no committed txn for the current epoch, or
    // a txn whose content does not match its epoch binding, must never
    // unlock the vault.
    #[test]
    fn rekey_txn_adoption_fails_closed() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let (dev2_id, _) = enroll_second_device(&mut handle, dir.path(), &password);
        let dev3_id = enroll_third_device(&mut handle, dir.path());
        let actor_id = handle.device_id;
        let result = handle.keys_mut().revoke_device_and_rekey(dev3_id).unwrap();
        let new_epoch = result.new_epoch;
        let txn_path = dir.path().join(format!("meta/rekey/{new_epoch}.txn"));
        let txn_json = std::fs::read_to_string(&txn_path).unwrap();
        drop(handle);

        // Keep the F1 heal from impersonating the actor: a real survivor
        // cannot unwrap another device's keywrap, so the actor's keywrap
        // file must not offer a heal path in this shared-dir simulation.
        std::fs::remove_file(dir.path().join(format!("meta/keywrap/{actor_id}.json"))).unwrap();

        // Case 1: txn missing (never synced) -> survivor stays locked out.
        std::fs::remove_file(&txn_path).unwrap();
        let mut survivor = VaultHandle::open(dir.path()).unwrap();
        assert_eq!(survivor.device_id, dev2_id);
        assert!(survivor.unlock(&password).is_err());
        drop(survivor);

        // Case 2: txn present but content does not match its file name
        // (tampered or partially synced) -> fail closed.
        let mut tx: crate::keys::rotation::RekeyTransaction =
            serde_json::from_str(&txn_json).unwrap();
        tx.new_epoch += 1;
        std::fs::write(&txn_path, serde_json::to_string_pretty(&tx).unwrap()).unwrap();
        let mut survivor = VaultHandle::open(dir.path()).unwrap();
        assert!(survivor.unlock(&password).is_err());
    }

    #[test]
    fn revoke_device_and_rekey_re_encrypts_and_persists() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Enroll a second device directly in the registry
        let dev2_id = uuid::Uuid::new_v4();
        let dev2_ed = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let dev2_x = x25519_dalek::StaticSecret::random_from_rng(&mut rand::rng());
        let dev2_x_pub = x25519_dalek::PublicKey::from(&dev2_x);

        handle
            .device_manager
            .registry
            .enroll_with_id(
                dev2_id,
                "device-2".into(),
                dev2_x_pub.to_bytes(),
                dev2_ed.verifying_key().to_bytes(),
                Some(handle.device_id),
            )
            .unwrap();
        handle.sync_registry_from_device_manager();

        // Write keywrap for dev2
        let unlocked = handle.unlocked();
        let (eph, ct, tag) = crate::crypto::hpke_wrap::wrap_key(
            unlocked.root().expect("root in test").as_bytes(),
            &dev2_x_pub,
            "root-key-keywrap",
        )
        .unwrap();
        let _ = unlocked;
        let kw = serde_json::json!({
            "device_id": dev2_id.to_string(),
            "ephemeral_public": hex::encode(eph),
            "encrypted_key": hex::encode(ct),
            "tag": hex::encode(tag),
        });
        std::fs::write(
            dir.path().join(format!("meta/keywrap/{dev2_id}.json")),
            serde_json::to_string_pretty(&kw).unwrap(),
        )
        .unwrap();

        // Add a cipher
        let input = CipherInput {
            name: "Secret".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user".into()),
                password: Some("pass123".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: Some("sensitive note".into()),
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id1 = handle.ciphers_mut().add_cipher(&input).unwrap();

        let old_epoch = handle.unlocked().current_epoch;

        // Revoke dev2
        let result = handle.keys_mut().revoke_device_and_rekey(dev2_id).unwrap();
        assert_eq!(result.revoked_device_id, dev2_id);
        assert_eq!(result.revoked_name, "device-2");
        assert_ne!(result.new_epoch, old_epoch);
        assert!(result.new_root_key.is_none()); // zeroized after use

        // Epoch changed in memory
        assert_ne!(handle.unlocked().current_epoch, old_epoch);

        // Dev2's keywrap removed, self keywrap present
        assert!(
            !dir.path()
                .join(format!("meta/keywrap/{dev2_id}.json"))
                .exists()
        );
        assert!(
            dir.path()
                .join(format!("meta/keywrap/{}.json", handle.device_id))
                .exists()
        );

        // No rotation-pending marker left
        assert!(!dir.path().join("meta/.rotation-pending").exists());

        // Cipher still decrypts correctly after re-encryption
        match handle.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.name, "Secret");
                match &c.kind {
                    crate::types::CipherKind::Login(d) => {
                        assert_eq!(d.password.as_deref(), Some("pass123"));
                    }
                    _ => panic!("expected login"),
                }
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Re-open vault and verify persistence with new keywrap
        let mut handle2 = VaultHandle::open(dir.path()).unwrap();
        handle2.unlock(&password).unwrap();
        assert_eq!(handle2.unlocked().current_epoch, result.new_epoch);
        match handle2.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Secret"),
            CipherRead::Locked(_) => panic!("expected decrypted after re-open"),
        }
    }

    #[test]
    fn revoke_device_cannot_revoke_self() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let self_id = handle.device_id;
        let result = handle.keys_mut().revoke_device_and_rekey(self_id);
        assert!(result.is_err());
        match result {
            Err(BaluardError::Vault(VaultError::InvalidOperation(msg))) => {
                assert!(msg.contains("cannot revoke the current device"));
            }
            _other => panic!("expected InvalidOperation"),
        }
    }

    #[test]
    fn revoke_device_re_encrypts_attachments_and_trash() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Enroll a second device
        let dev2_id = uuid::Uuid::new_v4();
        let dev2_ed = ed25519_dalek::SigningKey::generate(&mut rand::rng());
        let dev2_x = x25519_dalek::StaticSecret::random_from_rng(&mut rand::rng());
        let dev2_x_pub = x25519_dalek::PublicKey::from(&dev2_x);
        handle
            .device_manager
            .registry
            .enroll_with_id(
                dev2_id,
                "device-2".into(),
                dev2_x_pub.to_bytes(),
                dev2_ed.verifying_key().to_bytes(),
                Some(handle.device_id),
            )
            .unwrap();
        handle.sync_registry_from_device_manager();

        // Write keywrap for dev2
        let unlocked = handle.unlocked();
        let (eph, ct, tag) = crate::crypto::hpke_wrap::wrap_key(
            unlocked.root().expect("root in test").as_bytes(),
            &dev2_x_pub,
            "root-key-keywrap",
        )
        .unwrap();
        let _ = unlocked;
        let kw = serde_json::json!({
            "device_id": dev2_id.to_string(),
            "ephemeral_public": hex::encode(eph),
            "encrypted_key": hex::encode(ct),
            "tag": hex::encode(tag),
        });
        std::fs::write(
            dir.path().join(format!("meta/keywrap/{dev2_id}.json")),
            serde_json::to_string_pretty(&kw).unwrap(),
        )
        .unwrap();

        // Add a cipher with an attachment
        let attach_id = uuid::Uuid::new_v4();
        let input = CipherInput {
            name: "WithAttachment".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("user".into()),
                password: Some("pass".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![crate::vault::attachment::AttachmentMeta {
                id: attach_id.to_string(),
                filename: "secret.txt".into(),
                size: 12,
                encrypted_size: 0, // informational only (C4: blobs are tier-padded)
                mime_type: "text/plain".into(),
                created_at: 1000,
                blob_sha256: String::new(),
            }],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id1 = handle.ciphers_mut().add_cipher(&input).unwrap();

        // Write the encrypted attachment file
        let attach_dir = dir
            .path()
            .join("entries")
            .join(id1.to_string())
            .join("attachments");
        std::fs::create_dir_all(&attach_dir).unwrap();
        let item_key_epoch = handle.unlocked().current_epoch;
        let item_key = handle.ciphers().derive_item_key(id1, item_key_epoch);
        let enc_blob = crate::vault::attachment::encrypt_attachment(
            handle.vault_id,
            id1,
            attach_id,
            item_key.as_bytes(),
            b"hello world",
            item_key_epoch,
            1,
        )
        .unwrap();
        std::fs::write(attach_dir.join(format!("{attach_id}.enc")), &enc_blob).unwrap();

        // Add a cipher, then move it to trash
        let trash_input = CipherInput {
            name: "Trashed".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData {
                username: Some("trash".into()),
                password: Some("trashed-pass".into()),
                uris: Default::default(),
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
            favorite: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
            reprompt: false,
        };
        let id2 = handle.ciphers_mut().add_cipher(&trash_input).unwrap();
        handle.ciphers().delete_cipher(id2).unwrap(); // moves to trash

        // Revoke dev2
        let result = handle.keys_mut().revoke_device_and_rekey(dev2_id).unwrap();
        assert_eq!(result.revoked_device_id, dev2_id);

        // Verify attachment was re-encrypted (file still exists and is readable)
        let attach_path = attach_dir.join(format!("{attach_id}.enc"));
        assert!(
            attach_path.exists(),
            "attachment file should exist after rekey"
        );
        let new_enc_blob = std::fs::read(&attach_path).unwrap();
        let new_item_key = handle
            .ciphers()
            .derive_item_key(id1, handle.unlocked().current_epoch);
        let decrypted = crate::vault::attachment::decrypt_attachment(
            handle.vault_id,
            id1,
            attach_id,
            new_item_key.as_bytes(),
            &new_enc_blob,
        )
        .unwrap();
        assert_eq!(*decrypted, *b"hello world");

        // Verify trashed cipher still decrypts
        match handle.ciphers().get_cipher(id2).unwrap() {
            CipherRead::Decrypted(c) => assert_eq!(c.name, "Trashed"),
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }

        // Verify no .tmp files remain anywhere
        fn check_no_tmp(dir: &Path) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        check_no_tmp(&p);
                    } else {
                        assert!(
                            p.extension().is_none_or(|e| e != "tmp"),
                            "leftover .tmp file: {}",
                            p.display()
                        );
                    }
                }
            }
        }
        check_no_tmp(dir.path());
    }

    // ── Tag tests ──

    #[test]
    fn tag_validation_rejects_empty() {
        assert!(CiphersView::validate_tag("").is_err());
        assert!(CiphersView::validate_tag("   ").is_err());
        assert!(CiphersView::validate_tag("\t\n").is_err());
        assert!(CiphersView::validate_tag("valid").is_ok());
    }

    #[test]
    fn tag_validation_max_length() {
        let long_tag = "a".repeat(65);
        assert!(CiphersView::validate_tag(&long_tag).is_err());
        let exact_tag = "a".repeat(64);
        assert!(CiphersView::validate_tag(&exact_tag).is_ok());
    }

    #[test]
    fn tag_validation_normalizes_case() {
        let result = CiphersView::validate_tag("Work").unwrap();
        assert_eq!(result, "work");
    }

    #[test]
    fn create_cipher_with_tags() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input = CipherInput {
            name: "Tagged".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["work".into(), "email".into()],
        };
        let id = handle.ciphers_mut().add_cipher(&input).unwrap();

        let result = handle.ciphers().get_cipher(id).unwrap();
        match result {
            CipherRead::Decrypted(c) => {
                assert_eq!(c.tags, vec!["work".to_string(), "email".to_string()]);
            }
            CipherRead::Locked(_) => panic!("expected decrypted"),
        }
    }

    #[test]
    fn rebuild_tag_index() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Create ciphers with various tags
        let input1 = CipherInput {
            name: "A".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["work".into(), "email".into()],
        };
        let input2 = CipherInput {
            name: "B".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["personal".into(), "email".into()],
        };
        handle.ciphers_mut().add_cipher(&input1).unwrap();
        handle.ciphers_mut().add_cipher(&input2).unwrap();

        handle.ciphers().rebuild_tag_index().unwrap();
        let tags = handle.ciphers().list_tags().unwrap();
        assert_eq!(
            tags,
            vec![
                "email".to_string(),
                "personal".to_string(),
                "work".to_string()
            ]
        );
    }

    #[test]
    fn add_cipher_batch_defers_index_and_reads_stay_complete() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Seed via the regular add so a real on-disk index exists.
        handle
            .ciphers_mut()
            .add_cipher(&{
                let mut ci = CipherInput::default();
                ci.name = "Seed".into();
                ci.kind = crate::types::CipherKind::Login(Default::default());
                ci
            })
            .unwrap();

        let index_key =
            crate::crypto::hkdf_derive::derive_index_key(&handle.unlocked().meta_ikm()).unwrap();
        let count_indexed = |handle: &VaultHandle| -> usize {
            match index::read_sharded(handle.vault_id, &handle.path.join("meta"), &index_key) {
                Some((ciphers, skipped)) => ciphers.len() + skipped.len(),
                None => 0,
            }
        };
        assert_eq!(count_indexed(&handle), 1, "seed add must build the index");

        for i in 0..4 {
            handle
                .ciphers_mut()
                .add_cipher_batch(&{
                    let mut ci = CipherInput::default();
                    ci.name = format!("Batch {i}");
                    ci.kind = crate::types::CipherKind::Login(Default::default());
                    ci
                })
                .unwrap();
        }

        // Deferral pinned: the index still holds only the seed although
        // four ciphers exist on disk. Restoring a per-add rebuild in
        // add_cipher_batch fails this assertion.
        assert_eq!(
            count_indexed(&handle),
            1,
            "batch adds must not touch the index"
        );

        // The reader's set-equality staleness guard diverges and heals to
        // the full on-disk set: deferred adds never strand data.
        assert_eq!(handle.ciphers().list_cipher_meta().unwrap().len(), 5);

        // The explicit post-batch rebuild realigns the index with disk.
        handle.ciphers().rebuild_index().unwrap();
        assert_eq!(count_indexed(&handle), 5);
    }

    #[test]
    fn create_tag_to_index() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        handle.ciphers_mut().create_tag("Work").unwrap();
        let tags = handle.ciphers().list_tags().unwrap();
        assert_eq!(tags, vec!["work".to_string()]);

        // Idempotent
        handle.ciphers_mut().create_tag("WORK").unwrap();
        let tags2 = handle.ciphers().list_tags().unwrap();
        assert_eq!(tags2, vec!["work".to_string()]);
    }

    #[test]
    fn rename_tag_updates_ciphers() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input1 = CipherInput {
            name: "A".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["old-tag".into()],
        };
        let input2 = CipherInput {
            name: "B".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["old-tag".into(), "keep".into()],
        };
        let id1 = handle.ciphers_mut().add_cipher(&input1).unwrap();
        let id2 = handle.ciphers_mut().add_cipher(&input2).unwrap();

        let count = handle
            .ciphers_mut()
            .rename_tag("old-tag", "new-tag")
            .unwrap();
        assert_eq!(count, 2);

        // Verify cipher 1
        let c1 = match handle.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("expected decrypted"),
        };
        assert_eq!(c1.tags, vec!["new-tag".to_string()]);

        // Verify cipher 2
        let c2 = match handle.ciphers().get_cipher(id2).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("expected decrypted"),
        };
        assert!(c2.tags.contains(&"new-tag".to_string()));
        assert!(c2.tags.contains(&"keep".to_string()));

        // Index updated
        let tags = handle.ciphers().list_tags().unwrap();
        assert!(!tags.contains(&"old-tag".to_string()));
        assert!(tags.contains(&"new-tag".to_string()));
    }

    #[test]
    fn delete_tag_removes_from_ciphers() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let input1 = CipherInput {
            name: "A".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["delete-me".into(), "keep".into()],
        };
        let input2 = CipherInput {
            name: "B".into(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::Login(crate::types::LoginData::default()),
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec!["keep".into()],
        };
        let id1 = handle.ciphers_mut().add_cipher(&input1).unwrap();
        let id2 = handle.ciphers_mut().add_cipher(&input2).unwrap();

        let count = handle.ciphers_mut().delete_tag("delete-me").unwrap();
        assert_eq!(count, 1);

        // Verify cipher 1 no longer has delete-me
        let c1 = match handle.ciphers().get_cipher(id1).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("expected decrypted"),
        };
        assert_eq!(c1.tags, vec!["keep".to_string()]);

        // Verify cipher 2 untouched
        let c2 = match handle.ciphers().get_cipher(id2).unwrap() {
            CipherRead::Decrypted(c) => c,
            _ => panic!("expected decrypted"),
        };
        assert_eq!(c2.tags, vec!["keep".to_string()]);

        // Index updated
        let tags = handle.ciphers().list_tags().unwrap();
        assert!(!tags.contains(&"delete-me".to_string()));
        assert!(tags.contains(&"keep".to_string()));
    }

    /// Regression for the settings split (2026-06-26): display prefs (theme,
    /// lang) must live in plaintext settings-pub.json; the rest must be
    /// encrypted under the root key in settings.enc. slug confirmed to have no
    /// pre-unlock consumer, so it lives in the encrypted half.
    #[test]
    fn settings_split_roundtrip_and_encryption() {
        let (dir, password) = create_test_vault();

        // Open + unlock, save settings across both halves.
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let settings = crate::vault::manifest::VaultSettings {
            vault_timeout: crate::vault::manifest::VaultTimeout::Minutes(15),
            family_shared_collection: None,
            default_add_collection: None,
            personal_merge: None,
            theme: Some(crate::types::ThemeMode::Dark),
            lang: Some("es".into()),
            default_uri_match: Some(crate::types::UriMatchStrategy::Exact),
            fetch_favicons: Some(false),
            slug: Some("leaky-slug".into()),
            display_name: None,
            subtitle: None,
            avatar_ext: None,
            custom_equivalent_domains: None,
            suggest_app_logins: None,
            trusted_app_packages: None,
            rejected_app_packages: None,
            enrollment_policy: crate::vault::manifest::EnrollmentPolicy::Personal,
            space_invite_authority: Default::default(),
            allow_viewer_export: false,
            guest_enabled: None,
            trash_policy: Default::default(),
            restore_policy: Default::default(),
            join_approval: Default::default(),
            quorum_admin_ops: None,
            collection_create_authority: Default::default(),
        };
        handle.save_settings(&settings).unwrap();

        // Public file is plaintext and contains only theme + lang.
        let pub_str = std::fs::read_to_string(dir.path().join("meta/settings-pub.json")).unwrap();
        assert!(
            pub_str.contains("\"theme\""),
            "public file must contain theme"
        );
        assert!(
            pub_str.contains("\"lang\""),
            "public file must contain lang"
        );
        assert!(
            !pub_str.contains("slug"),
            "slug must NOT be in plaintext public file"
        );
        assert!(!pub_str.contains("enrollment_policy"));
        assert!(!pub_str.contains("fetch_favicons"));

        // Encrypted file is NOT plaintext JSON of those fields.
        let enc_bytes = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        let enc_str = String::from_utf8_lossy(&enc_bytes);
        assert!(
            !enc_str.contains("leaky-slug"),
            "slug must be encrypted, not plaintext"
        );
        assert!(!enc_str.contains("enrollment_policy"));

        // Legacy settings.json must be removed after migration.
        assert!(!dir.path().join("meta/settings.json").exists());

        // Re-open and read back: all fields round-trip.
        let read_back = handle.get_settings().unwrap();
        assert_eq!(read_back.theme, Some(crate::types::ThemeMode::Dark));
        assert_eq!(read_back.lang.as_deref(), Some("es"));
        assert_eq!(read_back.slug.as_deref(), Some("leaky-slug"));
        assert_eq!(read_back.fetch_favicons, Some(false));
        assert_eq!(
            read_back.enrollment_policy,
            crate::vault::manifest::EnrollmentPolicy::Personal
        );
    }

    /// Regression: a settings save that changes no field must leave
    /// settings.enc byte-identical. Every write re-encrypts with a fresh
    /// nonce, so a blind rewrite dirties the git-tracked file forever on a
    /// device that never commits. A real field change must still write.
    #[test]
    fn settings_rewrite_with_identical_content_keeps_bytes() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let before = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        // The legacy-file cleanup must still run on a skipped write.
        std::fs::write(dir.path().join("meta/settings.json"), b"{}").unwrap();
        let settings = handle.get_settings().unwrap();
        handle.save_settings(&settings).unwrap();
        let after = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        assert_eq!(
            before, after,
            "an identical settings rewrite must not churn settings.enc bytes"
        );
        assert!(!dir.path().join("meta/settings.json").exists());

        let mut changed = settings.clone();
        changed.fetch_favicons = Some(!changed.fetch_favicons.unwrap_or(true));
        handle.save_settings(&changed).unwrap();
        let rewritten = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        assert_ne!(
            before, rewritten,
            "a real settings change must still rewrite settings.enc"
        );

        // Undecryptable bytes (post-rotation, corrupt) must fall through
        // to a write: the rotation flows hand the device-name map in
        // directly, so the skip probe's decrypt failure must not strand
        // the file sealed under a stale key.
        std::fs::write(dir.path().join("meta/settings.enc"), b"garbage").unwrap();
        handle
            .write_settings_with_names(&settings, None, None, None)
            .expect("an undecryptable file must fall through to a write");
        let rescued = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        assert_ne!(rescued, b"garbage".to_vec());
        let parsed = handle
            .get_settings()
            .expect("the fall-through write must restore a readable file");
        assert_eq!(parsed, settings);
    }

    /// The persisted P2P flag survives unrelated settings saves, toggles
    /// no-op when unchanged, and parses false from pre-field files.
    #[test]
    fn p2p_enabled_flag_round_trip_and_idempotent_toggle() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        assert!(!handle.stored_p2p_enabled("dev-1").unwrap());
        handle.set_p2p_enabled("dev-1", true).unwrap();
        assert!(handle.stored_p2p_enabled("dev-1").unwrap());
        assert!(!handle.stored_p2p_enabled("dev-2").unwrap());

        // An unrelated settings save must not drop the flag.
        let mut s = handle.get_settings().unwrap();
        s.theme = Some(crate::types::ThemeMode::Light);
        handle.save_settings(&s).unwrap();
        assert!(handle.stored_p2p_enabled("dev-1").unwrap());

        // Lock + unlock: the flag is ciphertext on disk, not session state.
        handle.lock();
        handle.unlock(&password).unwrap();
        assert!(handle.stored_p2p_enabled("dev-1").unwrap());

        handle.set_p2p_enabled("dev-1", false).unwrap();
        assert!(!handle.stored_p2p_enabled("dev-1").unwrap());
    }

    /// p2p-nodeid-discovery: NodeIds publish into the encrypted settings
    /// map, so the map must round-trip, survive unrelated settings saves,
    /// and update in place. A settings.enc written before the field existed
    /// (serde default) must parse as an empty map, not an error.
    #[test]
    fn p2p_node_ids_round_trip_survive_settings_save_and_legacy_parse() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let node_id = "a".repeat(64);
        handle.store_p2p_node_id("dev-1", &node_id).unwrap();
        assert_eq!(
            handle.stored_p2p_node_ids().unwrap().get("dev-1"),
            Some(&node_id)
        );

        // An unrelated settings save must not drop the map.
        let mut s = handle.get_settings().unwrap();
        s.theme = Some(crate::types::ThemeMode::Light);
        handle.save_settings(&s).unwrap();
        assert_eq!(
            handle.stored_p2p_node_ids().unwrap().get("dev-1"),
            Some(&node_id),
            "save_settings must carry the NodeId map across the rewrite"
        );

        // Re-publishing the same NodeId keeps the file byte-identical
        // (the unchanged-skip keeps sync commits quiet).
        let before = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        handle.store_p2p_node_id("dev-1", &node_id).unwrap();
        let after = std::fs::read(dir.path().join("meta/settings.enc")).unwrap();
        assert_eq!(before, after);

        // A different NodeId replaces the entry.
        let rotated = "b".repeat(64);
        handle.store_p2p_node_id("dev-1", &rotated).unwrap();
        assert_eq!(
            handle.stored_p2p_node_ids().unwrap().get("dev-1"),
            Some(&rotated)
        );

        // Legacy map carry: the write path must preserve OTHER devices'
        // entries when a caller rewrites with an explicit map.
        handle.store_p2p_node_id("dev-2", &node_id).unwrap();
        let maps = handle.stored_p2p_node_ids().unwrap();
        assert_eq!(maps.get("dev-2"), Some(&node_id));
        assert_eq!(maps.len(), 2);

        // A settings.enc without the field (pre-feature) parses empty.
        let meta_ikm = handle.unlocked().meta_ikm();
        let key = crate::crypto::hkdf_derive::derive_settings_key(&meta_ikm).unwrap();
        let enc_path = dir.path().join("meta/settings.enc");
        let data = std::fs::read(&enc_path).unwrap();
        let plain = crate::crypto::aead::decrypt(
            &key,
            &crate::vault::envelope::deserialize(&data).unwrap(),
        )
        .unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        v.as_object_mut().unwrap().remove("p2p_node_ids");
        handle
            .encrypt_and_write_meta(
                &key,
                &serde_json::to_vec(&v).unwrap(),
                &enc_path,
                handle.unlocked().current_epoch,
            )
            .unwrap();
        assert!(handle.stored_p2p_node_ids().unwrap().is_empty());
    }

    /// Regression: a vault with a legacy plaintext settings.json must migrate
    /// transparently on first get_settings (post-unlock). Nothing lost.
    #[test]
    fn settings_legacy_json_migrates_on_read() {
        let (dir, password) = create_test_vault();

        // Simulate a TRUE pre-split legacy vault: creation always writes the
        // split files now, so drop them — a real legacy vault predates both.
        std::fs::remove_file(dir.path().join("meta/settings.enc")).unwrap();
        std::fs::remove_file(dir.path().join("meta/settings-pub.json")).unwrap();

        // Write a legacy plaintext settings.json with mixed fields.
        let legacy = serde_json::json!({
            "vault_timeout": "OnRestart",
            "theme": "dark",
            "lang": "es",
            "default_uri_match": "exact",
            "fetch_favicons": false,
            "slug": "legacy-vault",
            "enrollment_policy": "Strict",
        });
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        std::fs::write(
            dir.path().join("meta/settings.json"),
            serde_json::to_string_pretty(&legacy).unwrap(),
        )
        .unwrap();

        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        // Read picks up the legacy values via the fallback path.
        let s = handle.get_settings().unwrap();
        assert_eq!(s.slug.as_deref(), Some("legacy-vault"));
        assert_eq!(s.lang.as_deref(), Some("es"));
        assert_eq!(s.fetch_favicons, Some(false));

        // A save migrates: writes the split files and drops settings.json.
        handle.save_settings(&s).unwrap();
        assert!(dir.path().join("meta/settings-pub.json").exists());
        assert!(dir.path().join("meta/settings.enc").exists());
        assert!(!dir.path().join("meta/settings.json").exists());
    }

    /// Regression: a keystore-less vault with multiple devices and a sealed
    /// device-privkey file must open in locked state and resolve the local device_id.
    #[test]
    fn multi_device_locked_open_with_sealed_devkey_and_no_keyring() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let password = "test-password-123!";

        // 1. Create vault (device 1). Creation always persists settings
        // (Personal defaults), so the phrase enrollment below resolves the
        // real policy from settings.enc.
        let (_h, secrets) = creation::VaultCreator::new(path, password, "Desktop")
            .kdf_profile(crate::types::KdfProfile::MobileLow)
            .execute()
            .unwrap();

        // 2. Enroll device 2 with recovery phrase
        let (x25519_secret, x25519_public) = crate::crypto::hpke_wrap::generate_x25519_keypair();
        let (ed25519_signing, ed25519_verifying) =
            crate::crypto::signature::generate_ed25519_keypair();
        let dev2_id = Uuid::new_v4();
        let payload = crate::device_manager::EnrollmentPayload {
            device_id: dev2_id,
            encryption_public_key: hex::encode(x25519_public.to_bytes()),
            signing_public_key: hex::encode(crate::crypto::signature::verifying_key_bytes(
                &ed25519_verifying,
            )),
            timestamp: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            nonce: hex::encode([1u8; 32]),
            name: "Mobile".into(),
            vault_id: None,
            epoch: None,
            registry_version: None,
            hybrid_encryption_public_key: None,
            pq_signing_public_key: None,
            sig_algo: 0,
        };

        let mut dm = DeviceManager::load_from_vault(path).unwrap();
        let res = dm
            .enroll_with_recovery_phrase(
                &payload,
                &secrets.recovery_phrase.phrase(),
                x25519_secret,
                ed25519_signing,
            )
            .unwrap();

        // Write device 2's device-privkey.json as sealed file with device 2's keys
        let kek =
            crate::crypto::kdf::derive_kek(password, &VaultHandle::open(path).unwrap().kdf_params)
                .unwrap();
        let devkey_seal = crate::crypto::hkdf_derive::derive_devkey_seal_key(&kek).unwrap();
        let privkey_json = serde_json::json!({
            "device_id": dev2_id.to_string(),
            "x25519_private": hex::encode(res.x25519_secret.to_bytes()),
            "ed25519_private": hex::encode(res.ed25519_signing.to_bytes()),
        });
        crate::vault::device_privkey::seal_file(
            &path.join("meta/device-privkey.json"),
            &privkey_json.to_string(),
            &devkey_seal,
            Some(dev2_id),
        )
        .unwrap();

        // Verify meta/keywrap has 2 files
        let kw_count = std::fs::read_dir(path.join("meta/keywrap"))
            .unwrap()
            .count();
        assert_eq!(kw_count, 2);

        // Verify file is sealed
        assert_eq!(
            crate::vault::device_privkey::file_kind(&path.join("meta/device-privkey.json")),
            crate::vault::device_privkey::PrivkeyFileKind::Sealed
        );

        // 3. Open locked vault — must find device 2 without password or keyring
        let mut handle = VaultHandle::open(path).unwrap();
        assert_eq!(handle.device_id, dev2_id);

        // 4. Unlock vault
        handle.unlock(password).unwrap();
        assert!(handle.is_unlocked());

        // 5. Test F1 self-healing: spoof meta/device-id with device 1's ID
        handle.lock();
        let dev1_id = secrets.device_id;
        crate::vault::device_privkey::write_device_id(path, dev1_id).unwrap();

        // Re-open: fast path selects dev1_id initially
        let mut handle2 = VaultHandle::open(path).unwrap();
        assert_eq!(handle2.device_id, dev1_id);

        // Unlock should heal and succeed by falling back to dev2_id
        handle2.unlock(password).unwrap();
        assert!(handle2.is_unlocked());
        assert_eq!(handle2.device_id, dev2_id);

        // Verify meta/device-id was corrected
        assert_eq!(
            crate::vault::device_privkey::read_device_id(path),
            Some(dev2_id)
        );
    }

    /// P8c-2: the invite's transport username rides the approval into the
    /// member record, so offboarding can strike the seat later.
    #[test]
    fn approve_join_records_transport_username() {
        let temp = tempfile::tempdir().unwrap();
        let owner = temp.path().join("owner");
        let (mut handle, _secrets) =
            crate::vault::creation::VaultCreator::new(&owner, "owner-pass", "OwnerDevice")
                .kdf_profile(crate::types::KdfProfile::MobileLow)
                .initialize_git(true)
                .execute()
                .unwrap();
        handle.unlock("owner-pass").unwrap();
        let code = handle
            .spaces_mut()
            .invite_create(
                crate::vault::members::MemberRole::Editor,
                Some("gituser".into()),
            )
            .unwrap();
        // The invite record must be committed so the joiner's clone
        // carries it (same flow as the S1a-2 ceremony).
        let owner_seal = handle.devkey_seal();
        let engine_o = crate::sync::engine::SyncEngine::new(
            &owner,
            &handle.device_id.to_string(),
            owner_seal.as_deref(),
        );
        let repo_o = engine_o.open_repo().unwrap();
        engine_o.commit_all(&repo_o, "invite").unwrap();

        let joiner = temp.path().join("joiner");
        git2::Repository::clone(owner.to_str().unwrap(), &joiner).unwrap();
        let intro_code =
            crate::vault::members::create_introduction(&joiner, &code, "member-pass", "Joiner")
                .unwrap();
        let member_id = handle.spaces_mut().approve_join(&intro_code).unwrap();
        let row = crate::vault::members::member_file_by_id(&owner, member_id).unwrap();
        assert_eq!(row.transport_username.as_deref(), Some("gituser"));
    }

    #[test]
    fn h7_restore_cipher_checks_lock_and_allows_legacy_personal_flat_trash() {
        let dir = tempfile::tempdir().unwrap();
        let (handle, _) = crate::vault::creation::VaultCreator::new(dir.path(), "pw", "h7")
            .kdf_profile(crate::types::KdfProfile::MobileLow)
            .initialize_git(false)
            .execute()
            .unwrap();
        let mut handle = VaultHandle::open(&handle.path).unwrap();
        handle.unlock("pw").unwrap();

        let id = Uuid::new_v4();
        let trash_file = handle.path.join("trash").join(format!("{id}.enc"));
        std::fs::create_dir_all(trash_file.parent().unwrap()).unwrap();
        std::fs::write(&trash_file, b"cipher-bytes").unwrap();

        // Locked vault must fail before touching trash on disk.
        handle.lock();
        let err = handle.ciphers().restore_cipher(id).unwrap_err();
        assert!(
            matches!(err, BaluardError::Vault(VaultError::Locked)),
            "H7: locked restore_cipher must fail with Locked, got: {err:?}"
        );
        assert!(
            trash_file.exists(),
            "H7: trash file must stay intact when locked"
        );

        // Re-unlock personal vault without meta/members (legacy shape): flat trash restore works.
        if handle.path.join("meta/members").exists() {
            std::fs::remove_dir_all(handle.path.join("meta/members")).unwrap();
        }
        handle.unlock("pw").unwrap();
        assert!(!handle.path.join("meta/members").exists());
        let active_file = handle.path.join("ciphers").join(format!("{id}.enc"));
        handle.ciphers().restore_cipher(id).unwrap();
        assert!(active_file.exists());
        assert!(!trash_file.exists());
    }

    #[test]
    fn migrate_v1_and_v2_envelopes_to_v3_safely() {
        let dir = tempfile::tempdir().unwrap();
        let (mut handle, _) = crate::vault::creation::VaultCreator::new(dir.path(), "pw", "dev")
            .kdf_profile(crate::types::KdfProfile::MobileLow)
            .initialize_git(false)
            .execute()
            .unwrap();
        handle.unlock("pw").unwrap();

        let make_input = |name: &str, notes: &str| crate::types::CipherInput {
            name: name.to_string(),
            folder_id: None,
            collection_id: None,
            kind: crate::types::CipherKind::SecureNote,
            favorite: false,
            reprompt: false,
            notes: Some(notes.to_string()),
            custom_fields: Vec::new(),
            created_at: None,
            password_history: Vec::new(),
            attachments: Vec::new(),
            archived: false,
            tags: Vec::new(),
        };
        let id1 = handle
            .ciphers_mut()
            .add_cipher(&make_input("v1-note", "secret-1"))
            .unwrap();
        let id2 = handle
            .ciphers_mut()
            .add_cipher(&make_input("v2-note", "secret-2"))
            .unwrap();

        // Downgrade id1 to v1 and id2 to v2 on disk (matching legacy writer AADs).
        for (cid, legacy_ver) in [(id1, 1u8), (id2, 2u8)] {
            let p = handle.path.join("ciphers").join(format!("{cid}.enc"));
            let bytes = std::fs::read(&p).unwrap();
            let env = crate::vault::envelope::deserialize(&bytes).unwrap();
            let item_key = handle
                .ciphers()
                .resolve_item_key(handle.unlocked(), &p, cid, env.header.key_epoch)
                .unwrap();
            let pt = crate::vault::cipher::decrypt_cipher_raw(
                handle.vault_id,
                cid,
                &crate::vault::cipher::CipherFile {
                    id: cid,
                    envelope_bytes: bytes,
                },
                &item_key,
            )
            .unwrap();
            let padded = crate::vault::padding::pad(&pt, env.header.tier.unwrap()).unwrap();
            let aad = crate::crypto::aead::build_aad_for_version(
                legacy_ver,
                handle.vault_id,
                crate::types::ObjectType::Cipher,
                cid,
                env.header.tier,
                crate::ALG_AES_256_GCM,
                env.header.key_epoch,
                env.header.update_seq,
            );
            let mut legacy_header = env.header.clone();
            legacy_header.version = legacy_ver;
            let legacy_env = crate::crypto::aead::encrypt(
                item_key.as_bytes(),
                &padded,
                &aad,
                &crate::crypto::aead::build_random_nonce(),
                legacy_header,
            )
            .unwrap();
            std::fs::write(&p, crate::vault::envelope::serialize(&legacy_env).unwrap()).unwrap();
        }

        // Plant a corrupt .enc file to prove migration skips damaged entries without failing.
        let corrupt_id = Uuid::new_v4();
        let corrupt_path = handle
            .path
            .join("ciphers")
            .join(format!("{corrupt_id}.enc"));
        std::fs::write(&corrupt_path, b"\x02corrupt-data").unwrap();

        // Re-open, unlock, and migrate (also stamps meta/min-client-version.json).
        let _ = std::fs::remove_file(
            dir.path()
                .join(crate::vault::min_version::MIN_CLIENT_VERSION_FILE),
        );
        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        reopened.unlock("pw").unwrap();
        let migrated = reopened.keys().migrate_vault_to_v4().unwrap();
        assert_eq!(migrated, 3);
        assert!(
            dir.path()
                .join(crate::vault::min_version::MIN_CLIENT_VERSION_FILE)
                .exists()
        );

        for cid in [id1, id2] {
            let p = reopened.path.join("ciphers").join(format!("{cid}.enc"));
            let env = crate::vault::envelope::deserialize(&std::fs::read(&p).unwrap()).unwrap();
            assert_eq!(env.header.version, crate::BALUARD_VERSION);
        }
        assert!(matches!(
            reopened.ciphers().get_cipher(id1).unwrap(),
            CipherRead::Decrypted(c) if c.name == "v1-note" && c.notes.as_deref() == Some("secret-1")
        ));
        assert!(matches!(
            reopened.ciphers().get_cipher(id2).unwrap(),
            CipherRead::Decrypted(c) if c.name == "v2-note" && c.notes.as_deref() == Some("secret-2")
        ));
        assert_eq!(std::fs::read(&corrupt_path).unwrap(), b"\x02corrupt-data");

        // Idempotent: second run migrates 0 files.
        assert_eq!(reopened.keys().migrate_vault_to_v4().unwrap(), 0);
    }

    #[test]
    fn pq0_unlock_refuses_min_client_version_too_new() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let dev_id = handle.device_id;
        let privs =
            load_device_privkeys(&handle.path, dev_id, Some(&handle.unlocked().devkey_seal))
                .unwrap();
        let marker = crate::vault::min_version::MinClientVersionMarker::sign(
            "99.0.0",
            dev_id,
            &privs.ed25519,
        )
        .unwrap();
        marker.write_to_vault(dir.path()).unwrap();
        handle.lock();

        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        let err = reopened.unlock(&password).unwrap_err();
        assert!(
            matches!(
                err,
                BaluardError::Vault(VaultError::VaultMinClientTooNew { .. })
            ),
            "expected VaultMinClientTooNew, got: {err}"
        );
        assert!(err.to_string().contains("update Baluard"));
        // Version refusal must not charge brute-force rate limits.
        assert!(!dir.path().join("meta/kdf-attempts.json").exists());
    }

    #[test]
    fn pq0_unlock_refuses_unknown_future_suite_and_unlocks_hybrid_keywrap() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();
        let dev_id = handle.device_id;
        // Fresh PQ-1 vault uses HybridX2559MlKem768 right out of creation.
        let kw_raw =
            std::fs::read_to_string(dir.path().join(format!("meta/keywrap/{dev_id}.json")))
                .unwrap();
        let parsed_kw = crate::vault::keywrap::parse_keywrap_json(&kw_raw).unwrap();
        assert_eq!(
            parsed_kw.suite,
            Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768)
        );
        handle.lock();

        // Unknown future suites fail cleanly with HybridWrapRequiresUpdate
        // without reporting misleading KEM byte-length errors.
        let kw_path = dir.path().join(format!("meta/keywrap/{dev_id}.json"));
        let future_kw = serde_json::json!({
            "device_id": dev_id,
            "ephemeral_public": hex::encode([0xAAu8; 1120]),
            "encrypted_key": hex::encode([0xBBu8; 64]),
            "tag": hex::encode([0xCCu8; 16]),
            "suite": "FutureSuite99",
        });
        std::fs::write(&kw_path, serde_json::to_string_pretty(&future_kw).unwrap()).unwrap();

        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        let err = reopened.unlock(&password).unwrap_err();
        assert!(
            matches!(
                err,
                BaluardError::Crypto(CryptoError::HybridWrapRequiresUpdate)
            ),
            "expected HybridWrapRequiresUpdate, got: {err}"
        );
        assert!(err.to_string().contains("update Baluard"));
        assert!(!err.to_string().contains("expected 32 bytes"));
    }

    #[test]
    fn torn_smk_pending_heals_metadata_on_unlock() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        handle.spaces_mut().space_prepare().unwrap();
        handle.spaces_mut().space_flip().unwrap();

        let folder = crate::vault::manifest::Folder {
            id: Uuid::new_v4(),
            name: "PinnedFolder".into(),
            parent_id: None,
            icon: None,
        };
        handle.ciphers().save_folders(&[folder]).unwrap();

        // Simulate a torn SMK rotation: old_smk is recorded in smk.pending,
        // space_meta rotates to a new SMK, but folders remain sealed under old_smk.
        let root = handle.unlocked().root().unwrap().clone();
        let old_smk = handle.unlocked().smk.clone().unwrap();
        crate::vault::space_meta::write_smk_pending(dir.path(), &old_smk).unwrap();
        crate::vault::space_meta::rotate(dir.path(), &root).unwrap();
        handle.lock();

        let mut reopened = VaultHandle::open(dir.path()).unwrap();
        reopened.unlock(&password).unwrap();
        let folders = reopened.ciphers().list_folders().unwrap();
        assert_eq!(folders.len(), 1);
        assert_eq!(folders[0].name, "PinnedFolder");
        assert!(crate::vault::space_meta::read_smk_pending(dir.path()).is_none());
    }

    #[test]
    fn non_admin_cannot_manage_members() {
        let (dir, password) = create_test_vault();
        let mut handle = VaultHandle::open(dir.path()).unwrap();
        handle.unlock(&password).unwrap();

        let member_id = Uuid::new_v4();
        let row = crate::vault::members::MemberFile {
            id: member_id,
            display_name: "Editor".into(),
            email: None,
            role: crate::vault::members::MemberRole::Editor,
            trust: crate::vault::members::TrustLevel::Verified,
            identity_signing_pubkey: Some("00".repeat(32)),
            identity_signing_pubkey_previous: None,
            identity_rotation_signature: None,
            identity_rotated_at: None,
            reset: None,
            removed: None,
            removed_reason: None,
            transport_username: None,
            identity_wrap_pubkey: None,
            identity_hybrid_wrap_pubkey: None,
            extra: Default::default(),
        };
        crate::vault::members::write_member(dir.path(), &row).unwrap();
        crate::vault::members::write_device_binding(
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id: handle.device_id,
                member_id,
                extra: Default::default(),
            },
        )
        .unwrap();

        let other_id = Uuid::new_v4();
        let err_role = handle
            .spaces_mut()
            .member_set_role(other_id, crate::vault::members::MemberRole::Viewer)
            .unwrap_err();
        assert!(
            matches!(
                err_role,
                BaluardError::Vault(VaultError::InvalidOperation(_))
            ),
            "expected InvalidOperation for member_set_role, got: {err_role}"
        );
        let err_rm = handle.spaces_mut().member_remove(&[other_id]).unwrap_err();
        assert!(
            matches!(err_rm, BaluardError::Vault(VaultError::InvalidOperation(_))),
            "expected InvalidOperation for member_remove, got: {err_rm}"
        );
    }
}
