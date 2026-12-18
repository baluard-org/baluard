//! Key lifecycle domain facade: PQ ratchet, recovery kit, root key rotation,
//! device revocation, master password change, migration, and identity rotation.

use std::path::{Path, PathBuf};

use base64::Engine as _;
use uuid::Uuid;
use zeroize::Zeroize;

use super::cipher;
use super::handle::{
    UnlockedState, VaultHandle, VaultState, cache_device_signing_key, cached_device_signing_key,
    identity_artifact_snapshots, load_device_privkeys, parse_privkey_json, remove_tmp_files,
    remove_tmp_files_recursive, set_owner_only,
};
use crate::crypto::{hkdf_derive, hpke_wrap, kdf, signature};
use crate::error::{BaluardError, VaultError};
use crate::keys::hierarchy::RootKey;
use crate::types::CipherInput;

pub use super::space_access::{MemberRemovalReport, SpaceFlipReport};

/// Master-password derivation pair: the session key and the device-key
/// seal key, both 32-byte secrets.
pub type MasterDerivationPair = (zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>);

/// Stated mixed-fleet grace period (14 days) before prompting an epoch rotation
/// to exclude stale classical-only devices (ADR 0117 Wave PQ-1).
pub const PQ_MIXED_FLEET_GRACE_SECS: u64 = 14 * 86_400;

/// Fleet post-quantum upgrade status reported by [`VaultHandle::pq_fleet_status`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PqFleetStatus {
    pub all_hybrid: bool,
    pub vault_format_version: u8,
    pub classic_device_ids: Vec<Uuid>,
    pub hybrid_device_ids: Vec<Uuid>,
    pub grace_started_at: Option<u64>,
    pub grace_period_secs: u64,
    pub grace_elapsed_secs: u64,
    pub grace_expired: bool,
    pub min_client_version_stamped: bool,
}

/// Outcome of [`VaultHandle::rotate_pq_epoch`].
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PqEpochRotationReport {
    pub new_epoch: u64,
    pub vault_format_version: u8,
    pub excluded_device_ids: Vec<Uuid>,
    /// Entries that could not be re-encrypted and remain readable
    /// through classic wraps in recorded history.
    pub skipped_entries: usize,
    pub migrated_files: usize,
    pub min_client_version_stamped: bool,
    pub recommended_actions: String,
}

/// Disarm with `disarm()` only after a successful commit, then remove the
/// marker explicitly.
struct RotationGuard {
    vault_path: PathBuf,
    armed: bool,
}

impl RotationGuard {
    fn new(vault_path: &Path) -> Self {
        Self {
            vault_path: vault_path.to_path_buf(),
            armed: true,
        }
    }
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for RotationGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // NOTE: the pending marker is deliberately KEPT — an armed drop means
        // the rotation failed or panicked, and the next open must warn that
        // the vault may be in a mixed-epoch state (P4: an incomplete rotation
        // must never look complete).
        // Sweep meta/ and meta/keywrap/
        remove_tmp_files(&self.vault_path.join("meta"));
        remove_tmp_files(&self.vault_path.join("meta/keywrap"));
        // S3-7c review F9: ciphers and trash now hold collection
        // subdirectories — sweep their .tmp files recursively.
        remove_tmp_files_recursive(&self.vault_path.join("ciphers"));
        remove_tmp_files_recursive(&self.vault_path.join("trash"));
    }
}

/// Read-only view of key lifecycle, identity, and rotation operations on a [`VaultHandle`].
#[derive(Clone, Copy)]
pub struct KeyLifecycleView<'a>(pub(crate) &'a VaultHandle);

pub struct KeyLifecycleMut<'a>(pub(crate) &'a mut VaultHandle);

impl<'a> KeyLifecycleMut<'a> {
    pub fn as_view(&self) -> KeyLifecycleView<'_> {
        KeyLifecycleView(self.0)
    }

    /// keys drop (zeroized by their own Drop impls). Compromise-path
    /// rotation (admin re-wrap + Space notice) lands with S1a.
    pub fn rotate_identity(&mut self) -> Result<(), BaluardError> {
        let (wrap_key, recovery_pub_hex, recovery_hybrid_pub_hex) = {
            let meta_path = self.0.path.join("meta/identity-meta.json");
            let data = std::fs::read_to_string(&meta_path)
                .map_err(|e| VaultError::Metadata(format!("reading identity meta: {e}")))?;
            let meta: serde_json::Value = serde_json::from_str(&data)
                .map_err(|e| VaultError::Metadata(format!("parse identity meta: {e}")))?;
            let recovery_pub_hex = meta["recovery_pubkey_hex"]
                .as_str()
                .ok_or_else(|| {
                    VaultError::Metadata("identity meta missing recovery pubkey".into())
                })?
                .to_string();
            let recovery_hybrid_pub_hex = meta["recovery_hybrid_pubkey_hex"]
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let wrap_key = match &self.0.state {
                VaultState::Unlocked(u) => u.identity_wrap_key.clone(),
                VaultState::Locked => None,
            }
            .ok_or_else(|| {
                VaultError::Metadata(
                    "identity wrap key unavailable; full master-password unlock required".into(),
                )
            })?;
            (wrap_key, recovery_pub_hex, recovery_hybrid_pub_hex)
        };

        // S1a-4: member devices store identity artifacts member-scoped
        // (meta/members/<m>/), never in the synced meta/ root (meta/**
        // is admin-only and identity artifacts are per-member state).
        // Founder/legacy devices keep the meta/ paths.
        let member_scoped =
            crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id);
        // S1a-5/S1a-6: a tombstoned member (reset OR removal) cannot
        // rotate — the row is dead (their commits are refused at
        // verification anyway).
        if let Some(m) = member_scoped {
            let tombstoned = crate::vault::members::member_file_by_id(&self.0.path, m)
                .map(|row| row.reset.is_some() || row.removed.is_some())
                .unwrap_or(false);
            if tombstoned {
                return Err(VaultError::InvalidOperation(
                    "this member row is tombstoned; re-join with the admin's new invite".into(),
                )
                .into());
            }
        }
        let identity_path = match member_scoped {
            Some(m) => self
                .0
                .path
                .join(crate::vault::members::MEMBERS_DIR)
                .join(m.to_string())
                .join("identity.enc"),
            None => self.0.path.join("meta/identity.enc"),
        };
        let escrow_path = match member_scoped {
            Some(m) => self
                .0
                .path
                .join(crate::vault::members::MEMBERS_DIR)
                .join(m.to_string())
                .join("identity-escrow.json"),
            None => self.0.path.join("meta/identity-escrow.json"),
        };

        let new_keys = crate::vault::identity::IdentityKeys::generate()?;
        // P1 invariant, now actually true: the wrap self-heal and its
        // refusal run BEFORE any identity byte is written. The refusal
        // path (identity lost in memory while wraps exist) must leave
        // zero state change — previously it fired after the sealed
        // seed, escrow, and member-unlock material had already been
        // overwritten with the new identity, orphaning every wrap.
        let new_wrap_hex = hex::encode(new_keys.wrapping_pub_bytes());
        let new_hybrid_wrap_hex = hex::encode(new_keys.hybrid_wrapping_pub_bytes());
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| VaultError::InvalidOperation("device is not a vault member".into()))?;
        if let VaultState::Unlocked(u) = &self.0.state {
            match u.identity.as_ref() {
                Some(old_identity) => {
                    let old_hybrid = &old_identity.hybrid_wrapping_secret_bytes()[..];
                    crate::vault::collections::rewrap_own_grant_wraps_with_hybrid(
                        &self.0.path,
                        &member_id,
                        old_identity.wrapping_secret(),
                        Some(old_hybrid),
                        &new_wrap_hex,
                        Some(&new_hybrid_wrap_hex),
                    )?;
                    // S3-7a: the space meta wrap rides the same
                    // identity; same two-phase discipline.
                    crate::vault::space_meta::rewrap_own_space_wrap_with_hybrid(
                        &self.0.path,
                        &member_id,
                        old_identity.wrapping_secret(),
                        Some(old_hybrid),
                        &new_wrap_hex,
                        Some(&new_hybrid_wrap_hex),
                    )?;
                    // S4-2: group key wraps ride the same identity too.
                    crate::vault::groups::rewrap_own_gkwraps_with_hybrid(
                        &self.0.path,
                        &member_id,
                        old_identity.wrapping_secret(),
                        Some(old_hybrid),
                        &new_wrap_hex,
                        Some(&new_hybrid_wrap_hex),
                    )?;
                }
                None => {
                    // No old identity in memory: existing wraps would be
                    // orphaned by the rotation. Refuse while they exist.
                    if crate::vault::collections::has_grant_wraps(&self.0.path, &member_id)
                        || crate::vault::space_meta::has_space_wrap(&self.0.path, &member_id)
                        || crate::vault::groups::has_gkwraps(&self.0.path, &member_id)
                    {
                        return Err(VaultError::InvalidOperation(
                            "This device lost its identity key, so rotation is refused to keep the shared collection keys readable.".into(),
                        )
                        .into());
                    }
                }
            }
        }
        let sealed = crate::vault::identity::seal_identity(&wrap_key, &new_keys)?;
        super::write_vault_file(&identity_path, &sealed)?;
        // BL0126: the device-local passphrase fallback holds the RETIRED
        // seed (rotation has no passphrase key to re-seal it), so a
        // stale fallback would resurrect the old identity on a later
        // keyring-loss unlock. Drop it; kit recovery covers the loss.
        let _ = std::fs::remove_file(self.0.path.join("meta/identity-local.enc"));

        // Re-escrow: HPKE-wrap the new seed to the recovery pubkey so phrase
        // recovery keeps restoring the CURRENT identity.
        let recovery_pub: [u8; 32] = hex::decode(&recovery_pub_hex)
            .map_err(|e| VaultError::Metadata(format!("recovery pubkey hex: {e}")))?
            .try_into()
            .map_err(|_| VaultError::Metadata("recovery pubkey wrong length".into()))?;
        let recovery_hybrid_pub =
            match recovery_hybrid_pub_hex.as_deref() {
                Some(h) => Some(super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(
                    || VaultError::Metadata("recovery hybrid pubkey wrong length".into()),
                )?),
                None => None,
            };
        let escrow_wrapped = crate::crypto::hpke_wrap::wrap_for_recipient(
            &new_keys.seed(),
            &x25519_dalek::PublicKey::from(recovery_pub),
            recovery_hybrid_pub.as_deref(),
            "identity-escrow",
        )?;
        let escrow = serde_json::json!({
            "ephemeral_public": hex::encode(&escrow_wrapped.ephemeral_public),
            "encrypted_key": hex::encode(&escrow_wrapped.encrypted_key),
            "tag": hex::encode(escrow_wrapped.tag),
            "suite": escrow_wrapped.suite_name(),
        });
        super::write_vault_file(
            &escrow_path,
            serde_json::to_string_pretty(&escrow)
                .map_err(|e| VaultError::Metadata(format!("escrow serialization: {e}")))?
                .as_bytes(),
        )?;

        // S1a-4: member devices update their device-local sealed identity
        // seed so the rotation persists across lock/unlock.
        if member_scoped.is_some() {
            crate::vault::members::update_member_unlock_identity_seed(
                &self.0.path,
                &hex::encode(crate::vault::identity::seal_identity(&wrap_key, &new_keys)?),
            )?;
        }

        // Cache the new keys. S1a-4: identity rotation must be visible —
        // record the new identity pubkey + rotation timestamp in the
        // member record (self-service write; the commit ships it to every
        // client, whose contact reconciliation downgrades stale Verified
        // entries — the trust reset). No-op on legacy vaults without
        // member records.
        let vk_hex = hex::encode(new_keys.signing_key().verifying_key().as_bytes());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // S1a-4 review: sign the rotation payload with the NEW identity
        // key (proof of possession) and record the replaced key so the
        // structural rule can enforce previous-key continuity.
        // (The wrap self-heal + refusal ran ABOVE, before any identity
        // byte was written.)
        let previous_vk =
            crate::vault::members::identity_pubkey_for_device(&self.0.path, self.0.device_id);
        let rotation_payload = crate::vault::members::identity_rotation_payload(
            &member_id,
            &vk_hex,
            previous_vk.as_deref().unwrap_or(""),
        );
        use ed25519_dalek::Signer;
        let rotation_sig = hex::encode(new_keys.signing_key().sign(&rotation_payload).to_bytes());
        let new_hybrid_wrap_hex = hex::encode(new_keys.hybrid_wrapping_pub_bytes());
        crate::vault::members::set_member_identity_with_hybrid(
            &self.0.path,
            self.0.device_id,
            &vk_hex,
            previous_vk.as_deref(),
            &rotation_sig,
            now,
            Some(&new_wrap_hex),
            Some(&new_hybrid_wrap_hex),
        )?;
        if let Ok(mut ratchet) =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.0.path)
        {
            ratchet.mark_has_hybrid();
            ratchet.record_hybrid_member(member_id);
            let _ = ratchet.save(&self.0.path);
        }
        if let VaultState::Unlocked(u) = &mut self.0.state {
            u.identity = Some(new_keys);
        }
        // S1b-1: activity log (best-effort).
        self.0.spaces().emit_share_event(
            crate::vault::events::ShareEventKind::IdentityRotated,
            "identity rotated; contacts re-verify with the new card",
        );
        Ok(())
    }

    /// Unlock the vault using a pre-derived KEK, skipping the expensive
    /// Argon2id derivation. Runs the shared unlock tail: derive session/sync
    /// keys, HPKE-unwrap the Root Key, verify both canaries, swap state.
    ///
    /// Used by session PIN Quick Unlock: the daemon retains the KEK in
    /// memory (mlocked, zeroized on drop) after the first master-password
    /// unlock, and a PIN gate re-unlocks without re-running Argon2id. The
    /// PIN path does NOT record on-disk failed attempts; the daemon's
    /// per-vault PIN counter owns attempt accounting and nukes the escrow
    /// after `MAX_PIN_FAILURES` tries (Bitwarden-equivalent policy).
    ///
    /// No key material crosses IPC. `kek` is zeroized by the caller when done.
    /// S3-7b: member unlock tail for flipped (team-shape) vaults. The
    /// member's KEK opened their device-local sealed identity seed; their
    /// identity wrapping secret opens the identity-keyed space.wrap; the
    /// SMK expands to the meta IKM. No Root Key, no group key.
    #[allow(clippy::too_many_arguments)]
    /// be the owner's move (the change_master_password canary pattern).
    /// The new phrase is returned exactly once for immediate storage.
    pub fn rotate_recovery_phrase(&mut self, old_password: &str) -> Result<String, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }

        // Step 1: the password proves the caller is the owner (same canary
        // check change_master_password runs before touching anything).
        // Fail closed when the canary is absent: unlock guarantees a canary
        // somewhere, so a missing one means this device cannot verify the
        // password at all (review F2 — the old exists()-skip copied from
        // change_master_password would let a deleted canary wave any
        // string through).
        // Zeroized on scope exit: both derive from the old password.
        let old_kek = zeroize::Zeroizing::new(kdf::derive_kek(old_password, &self.0.kdf_params)?);
        let old_session_key = zeroize::Zeroizing::new(hkdf_derive::derive_session_key(&old_kek)?);
        let canary_path = self.0.path.join("meta/kek-canary.enc");
        if !canary_path.exists() {
            return Err(VaultError::Corrupt(
                "this device cannot verify the master password (password canary missing); unlock again on the device that created the vault".into(),
            )
            .into());
        }
        let canary_data = std::fs::read(&canary_path)?;
        super::canary::verify_kek_canary(&old_session_key, &canary_data)
            .map_err(|_| VaultError::Corrupt("old master password incorrect".into()))?;

        // Replacing an existing kit (including a family kit) is a kit
        // management action: role-gate it like the Space surfaces
        // (review S6). The password canary alone proves the credential,
        // not the authority.
        super::space_access::SpaceAccessView::assert_kit_admin(&self.0.path, self.0.device_id)?;

        // A flipped (team) Space recovers with its Space Recovery Kit, not
        // a personal phrase; the destructive personal recovery would reset
        // the device roster here (review F6/F4).
        if crate::vault::space_meta::shape_flipped(&self.0.path) {
            return Err(VaultError::Metadata(
                "This Space recovers with its Space Recovery Kit, not a personal phrase.".into(),
            )
            .into());
        }

        // Step 2: fresh phrase, fresh wrap key (creation Step 7 shape).
        let phrase = crate::recovery::RecoveryPhrase::generate()?;
        let recovery_x25519_secret = phrase.derive_classic_x25519_secret();
        let recovery_x25519_public = x25519_dalek::PublicKey::from(&recovery_x25519_secret);
        let (_rec_hybrid_sk, rec_hybrid_pub) = phrase.derive_hybrid_keypair();

        // Step 3: re-wrap the LIVE Root Key for the new phrase.
        let root_key = match &self.0.state {
            VaultState::Unlocked(u) => u.root()?.clone(),
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let wrapped_recovery = crate::crypto::hpke_wrap::wrap_for_recipient(
            root_key.as_bytes(),
            &recovery_x25519_public,
            Some(&rec_hybrid_pub),
            "recovery-keywrap",
        )?;

        // Step 4: overwrite the escrow; the old phrase is dead here.
        // Atomicity (review B3): snapshot the three files first and
        // restore them on any error — a half-rotation that leaves
        // recovery.json on the new phrase but the kit on the old one
        // would keep the retired phrase opening the vault.
        let snapshot_paths = [
            self.0.path.join("meta/recovery.json"),
            self.0.path.join("meta/identity-escrow.json"),
            self.0.path.join("meta/identity-meta.json"),
        ];
        let mut snapshots: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
        for p in snapshot_paths {
            if let Ok(old) = std::fs::read(&p) {
                snapshots.push((p, old));
            }
        }
        let kit_snapshot = if crate::vault::recovery_kit::kit_exists(&self.0.path)? {
            std::fs::read(self.0.path.join("meta/recovery-kit.json")).ok()
        } else {
            None
        };
        let restore_path = self.0.path.clone();
        let restore_snapshots =
            move |snapshots: &[(std::path::PathBuf, Vec<u8>)], kit_snapshot: &Option<Vec<u8>>| {
                for (p, old) in snapshots {
                    let _ = super::write_vault_file(p, old);
                }
                if let Some(old_kit) = kit_snapshot {
                    let _ = super::write_vault_file(
                        &restore_path.join("meta/recovery-kit.json"),
                        old_kit,
                    );
                }
            };
        let recovery_data = serde_json::json!({
            "ephemeral_public": hex::encode(&wrapped_recovery.ephemeral_public),
            "encrypted_key": hex::encode(&wrapped_recovery.encrypted_key),
            "tag": hex::encode(wrapped_recovery.tag),
            "suite": wrapped_recovery.suite_name(),
            "recovery_x25519_pubkey": hex::encode(recovery_x25519_public.as_bytes()),
            "recovery_hybrid_pubkey": hex::encode(&rec_hybrid_pub),
            "rotated_at": crate::vault::collections::now_secs_pub(),
        });
        if let Err(e) = super::write_vault_file(
            &self.0.path.join("meta/recovery.json"),
            serde_json::to_string_pretty(&recovery_data)
                .unwrap()
                .as_bytes(),
        ) {
            restore_snapshots(&snapshots, &kit_snapshot);
            return Err(e.into());
        }

        // Re-escrow the identity seed under the NEW phrase's pubkey.
        // Without this the old phrase would keep recovering the
        // identity forever, defeating the rotation.
        if let VaultState::Unlocked(u) = &self.0.state
            && let Some(identity) = &u.identity
        {
            let esc_wrapped = crate::crypto::hpke_wrap::wrap_for_recipient(
                &identity.seed(),
                &recovery_x25519_public,
                Some(&rec_hybrid_pub),
                "identity-escrow",
            )?;
            let escrow = serde_json::json!({
                "ephemeral_public": hex::encode(&esc_wrapped.ephemeral_public),
                "encrypted_key": hex::encode(&esc_wrapped.encrypted_key),
                "tag": hex::encode(esc_wrapped.tag),
                "suite": esc_wrapped.suite_name(),
            });
            if let Err(e) = super::write_vault_file(
                &self.0.path.join("meta/identity-escrow.json"),
                serde_json::to_string_pretty(&escrow).unwrap().as_bytes(),
            ) {
                restore_snapshots(&snapshots, &kit_snapshot);
                return Err(e.into());
            }
            let meta_path = self.0.path.join("meta/identity-meta.json");
            if let Ok(raw_meta) = std::fs::read_to_string(&meta_path)
                && let Ok(mut meta_doc) = serde_json::from_str::<serde_json::Value>(&raw_meta)
            {
                meta_doc["recovery_pubkey_hex"] =
                    serde_json::Value::String(hex::encode(recovery_x25519_public.as_bytes()));
                meta_doc["recovery_hybrid_pubkey_hex"] =
                    serde_json::Value::String(hex::encode(rec_hybrid_pub));
                let _ = super::write_vault_file(
                    &meta_path,
                    serde_json::to_string_pretty(&meta_doc).unwrap().as_bytes(),
                );
            }
        }

        // Personal vaults minted a kit from the ceremony phrase (and
        // rotation replaces it): the kit must follow the same rotation or
        // the retired phrase would keep opening the vault. Password canary
        // already proved ownership above, so no guardian gate applies.
        if crate::vault::recovery_kit::kit_exists(&self.0.path)?
            && let Err(e) = crate::vault::recovery_kit::enable_kit_with_phrase(
                &self.0.path,
                &root_key,
                self.0.vault_id,
                &phrase,
            )
        {
            restore_snapshots(&snapshots, &kit_snapshot);
            return Err(e);
        }

        Ok(phrase.phrase())
    }

    /// Change the master password. Requires unlocked vault.
    ///
    /// H1 fix: Re-derives KEK, re-wraps the Root Key, re-encrypts the KEK canary,
    /// updates KDF params, and disables stale biometric secrets.
    ///
    /// **Security note**: The master password gates the KEK canary (password verification)
    /// and the keywrap (encrypted via device X25519 key). The device private key
    /// (from OS keyring or `meta/device-privkey.json`) independently controls Root Key
    /// access. Password change alone does NOT protect against an attacker who holds
    /// the device private key. For post-compromise remediation, call `rotate_root_key()`
    /// or `revoke_device_and_rekey()` after changing the password.
    pub fn change_master_password(
        &mut self,
        old_password: &str,
        new_password: &str,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let root_key = match &self.0.state {
            VaultState::Unlocked(u) => u.root()?.clone(),
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let (new_session_key, new_devkey_seal) = KeyLifecycleView::change_master_password_files(
            &self.0.path,
            self.0.vault_id,
            self.0.device_id,
            &self.0.kdf_params,
            &root_key,
            old_password,
            new_password,
        )?;
        self.apply_master_password_change(new_session_key, new_devkey_seal);
        Ok(())
    }

    /// Commit the keys a completed change_master_password_files produced.
    /// A no-op on a locked vault: the files already carry the new keys
    /// and the next unlock verifies them.
    pub fn apply_master_password_change(
        &mut self,
        new_session_key: zeroize::Zeroizing<[u8; 32]>,
        new_devkey_seal: zeroize::Zeroizing<[u8; 32]>,
    ) {
        if let VaultState::Unlocked(ref mut u) = self.0.state {
            u.session_key = new_session_key;
            u.devkey_seal = new_devkey_seal;
        }
    }

    /// Complete the post-quantum upgrade by rotating to a fresh hybrid-only Root
    /// Key epoch and stamping `meta/min-client-version.json`. When
    /// `exclude_classic_devices` is true, any remaining outdated devices that lack
    /// hybrid keys are removed first.
    pub fn rotate_pq_epoch(
        &mut self,
        exclude_classic_devices: bool,
    ) -> Result<PqEpochRotationReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !self.0.unlocked().holds_root() {
            return Err(VaultError::InvalidOperation(
                "Only an administrator can complete the security upgrade.".into(),
            )
            .into());
        }
        let status = self.as_view().pq_fleet_status()?;
        if status.classic_device_ids.contains(&self.0.device_id) {
            return Err(VaultError::InvalidOperation(
                "This device must finish updating before ending compatibility mode.".into(),
            )
            .into());
        }
        if !status.classic_device_ids.is_empty() && !exclude_classic_devices {
            return Err(VaultError::InvalidOperation(
                "Update remaining devices first or confirm removing outdated devices to complete the upgrade."
                    .into(),
            )
            .into());
        }

        let seal_key = self.0.devkey_seal();
        let privkeys = load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())?;
        // Rotate FIRST, revoke after: revoking before a rotation that
        // can still fail would cut devices off with the old epoch half
        // retired and no rollback path. The fresh keywraps written for
        // the excluded devices below are deleted before any commit, so
        // they never reach history.
        let skipped_entries = self.rotate_root_key_internal(&status.classic_device_ids)?;

        let mut excluded_device_ids = Vec::new();
        for classic_id in &status.classic_device_ids {
            self.0.device_manager.registry.revoke(*classic_id)?;
            let kw_path = self.0.path.join(format!("meta/keywrap/{classic_id}.json"));
            let _ = std::fs::remove_file(&kw_path);
            excluded_device_ids.push(*classic_id);
        }
        if !excluded_device_ids.is_empty() {
            self.0.sync_registry_from_device_manager();
            self.0.device_manager.auto_save_result()?;
        }

        super::min_version::stamp_min_version(
            &self.0.path,
            super::min_version::PQ_V4_MIN_CLIENT_VERSION,
            self.0.device_id,
            &privkeys.ed25519,
        )?;
        let migrated_files = self.as_view().migrate_vault_to_v4()?;
        if let Ok(mut ratchet) = super::pq_ratchet::PqRatchetState::load_or_default(&self.0.path) {
            ratchet.mark_has_hybrid();
            // PQ-2: the admin cutover enters PQ signing mode. From now on
            // devices publish their ML-DSA keys on unlock and the AND
            // signature policy engages per device as keys land.
            ratchet.observe_pq_signing(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs(),
            );
            let _ = ratchet.save(&self.0.path);
        }

        Ok(PqEpochRotationReport {
            new_epoch: self.0.unlocked().current_epoch,
            vault_format_version: self.0.write_envelope_version(),
            excluded_device_ids,
            skipped_entries,
            migrated_files,
            min_client_version_stamped: self
                .0
                .path
                .join(super::min_version::MIN_CLIENT_VERSION_FILE)
                .exists(),
            recommended_actions: if skipped_entries > 0 {
                format!(
                    "{skipped_entries} entr{} stayed on the old key and remain readable through classic wraps in history; re-run the upgrade after fixing them. Change your most important passwords first (email, banking, and primary accounts).",
                    if skipped_entries == 1 { "y" } else { "ies" }
                )
            } else {
                "Previously synced history still contains older wraps. Change your most important passwords first (email, banking, and primary accounts)."
                    .to_string()
            },
        })
    }

    /// Lock the vault: zeroize all key material.
    /// File timestamp normalization runs in a background thread to avoid
    /// blocking the lock operation on large vaults.
    ///
    /// Requires unlocked vault.
    pub fn rotate_root_key(&mut self) -> Result<(), BaluardError> {
        self.0
            .spaces()
            .quorum_gate("rotate_root_key", &serde_json::json!({}))?;
        self.rotate_root_key_internal(&[]).map(|_| ())
    }

    /// The un-gated rotation worker. Internal callers that run under a
    /// DIFFERENT op's already-approved quorum (member removal's
    /// offboarding rotation) call this directly — re-entering the gate
    /// here would demand a second, unrelated approval mid-offboarding.
    /// `skip_wrapping`: devices to exclude from the new epoch's keywrap
    /// set (the pq-upgrade evictee list). Their keys may be junk — an
    /// unusable key must not abort the very rotation that evicts them.
    pub(crate) fn rotate_root_key_internal(
        &mut self,
        skip_wrapping: &[Uuid],
    ) -> Result<usize, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt(
                "rotation in progress, use finalize_rotation()".into(),
            )
            .into());
        }

        let old_epoch = match &self.0.state {
            VaultState::Unlocked(u) => u.current_epoch,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let new_epoch = old_epoch + 1;
        let new_root_key = RootKey::generate();
        let mut skipped_entries = 0usize;

        // Collect both active and trash cipher IDs
        let active_ids = self.0.ciphers().list_cipher_ids()?;
        let trash_ids = self.0.ciphers().list_trash_ids()?;
        let all_ids: Vec<(Uuid, bool)> = active_ids
            .iter()
            .map(|id| (*id, false))
            .chain(trash_ids.iter().map(|id| (*id, true)))
            .collect();

        // Write rotation-pending marker for crash recovery
        let pending_marker = self.0.path.join("meta/.rotation-pending");
        let pending_data = serde_json::json!({
            "old_epoch": old_epoch,
            "new_epoch": new_epoch,
        });
        std::fs::write(
            &pending_marker,
            serde_json::to_string_pretty(&pending_data).unwrap(),
        )?;
        let _ = set_owner_only(&pending_marker);
        // B-1 fix: arm the RAII guard so a panic or early-return mid-rotation
        // sweeps staged .tmp files (ciphers, canary, keywrap) and leaves the
        // marker in place for VaultHandle::open to reconcile. Without this, a
        // crash mid-rename-loop left a mixed-epoch vault with no recovery.
        let mut _guard = RotationGuard::new(&self.0.path);

        // Phase 1: Re-encrypt all ciphers to .tmp files (staged).
        // S3-7c: domain-aware — the flat-only path build silently skipped
        // every collection-scoped cipher (they stayed at the old epoch).
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let old_root = unlocked.root()?.clone();
        let mut staged_renames: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (cipher_id, is_trash) in &all_ids {
            let file_path = if *is_trash {
                self.0.ciphers().trash_file_path(*cipher_id)
            } else {
                self.0.ciphers().cipher_file_path(*cipher_id)
            };
            let Some(file_path) = file_path else {
                continue;
            };
            let envelope_bytes = std::fs::read(&file_path)?;
            let file = cipher::CipherFile {
                id: *cipher_id,
                envelope_bytes,
            };

            let (old_item_key, new_item_key) = self.0.ciphers().rotation_item_keys(
                unlocked,
                &old_root,
                &file_path,
                &file,
                old_epoch,
                new_epoch,
                &new_root_key,
            )?;
            // A corrupt entry must not abort the rotation mid-offboarding:
            // after the tombstone there is no retry, so the damaged file is
            // named loudly and left behind instead (2026-10-01 review).
            let mut existing = match self
                .0
                .ciphers()
                .ensure_item_schema_writable(unlocked, &file_path, &file)
                .and_then(|()| {
                    self.0
                        .ciphers()
                        .try_decrypt_cipher_at(unlocked, &file_path, &file)
                }) {
                Ok(c) => c,
                Err(e) => {
                    // Bytes-level rewrap for entries this build cannot
                    // parse: a newer client's kind must still move to the
                    // new epoch, because a revoked device keeps every old
                    // key. True corruption still skips loudly.
                    skipped_entries += 1;
                    if let Err(rewrap_err) = self.0.ciphers().rewrap_unknown_kind_cipher(
                        &file_path,
                        &file,
                        &old_item_key,
                        &new_item_key,
                        new_epoch,
                        &mut staged_renames,
                    ) {
                        eprintln!(
                            "rotation: entry {} stayed at the old key: parse ({e}), rewrap ({rewrap_err})",
                            file_path.display()
                        );
                    }
                    // The rewrap staged the entry and its attachments; the
                    // parsed-path body must not run for it either way.
                    continue;
                }
            };

            // P4: re-encrypt attachment blobs with the new item key (mirrors
            // revoke_device_and_rekey). Attachments live outside the cipher
            // envelope; skipping them strands every blob at the old epoch.
            let mut pin_updates: Vec<(usize, String)> = Vec::new();
            for (attach_idx, attach_meta) in existing.attachments.iter().enumerate() {
                // Validate the id before it touches a path: meta rides
                // the shared sync row, so a traversal-shaped id must
                // fail here, not probe the filesystem.
                let attach_uuid: Uuid = attach_meta
                    .id
                    .parse()
                    .map_err(|e| VaultError::Corrupt(format!("attachment id not a uuid: {e}")))?;
                let attach_dir = self
                    .0
                    .path
                    .join("entries")
                    .join(cipher_id.to_string())
                    .join("attachments");
                let attach_path = attach_dir.join(format!("{}.enc", attach_uuid));
                if !attach_path.exists() {
                    continue;
                }
                let enc_blob = std::fs::read(&attach_path)?;
                let mut plaintext = crate::vault::attachment::decrypt_attachment(
                    self.0.vault_id,
                    *cipher_id,
                    attach_uuid,
                    old_item_key.as_bytes(),
                    &enc_blob,
                )?;
                let env_version = self.0.write_envelope_version();
                let new_enc = crate::vault::attachment::encrypt_attachment_with_version(
                    env_version,
                    self.0.vault_id,
                    *cipher_id,
                    attach_uuid,
                    new_item_key.as_bytes(),
                    &plaintext,
                    new_epoch,
                    existing.update_seq,
                )?;
                plaintext.zeroize();
                pin_updates.push((attach_idx, crate::vault::attachment::blob_sha256(&new_enc)));
                let attach_tmp = attach_path.with_extension("enc.tmp");
                std::fs::write(&attach_tmp, &new_enc)?;
                staged_renames.push((attach_tmp, attach_path));
            }

            // B3: key rotation is a hash-pin update event — the rotated
            // ciphertext bytes are new, so the pin must track them or
            // every later download fails verification.
            for (i, pin) in pin_updates {
                existing.attachments[i].blob_sha256 = pin;
            }

            let input = CipherInput {
                name: existing.name.clone(),
                folder_id: existing.folder_id,
                collection_id: None,
                kind: existing.kind.clone(),
                favorite: existing.favorite,
                reprompt: existing.reprompt,
                notes: existing.notes.clone(),
                custom_fields: existing.custom_fields.clone(),
                created_at: Some(existing.created_at),
                password_history: existing.password_history.clone(),
                attachments: existing.attachments.clone(),
                archived: existing.archived,
                tags: existing.tags.clone(),
            };

            let env_version = self.0.write_envelope_version();
            let new_file = cipher::encrypt_cipher_with_version(
                env_version,
                self.0.vault_id,
                *cipher_id,
                &input,
                &new_item_key,
                new_epoch,
                existing.update_seq,
            )?;

            // Zeroize decrypted plaintext after re-encrypt (B-5: rotate_root_key
            // previously skipped this, leaving every secret in freed heap
            // after a routine non-revocation rotation).
            zeroize_decrypted_cipher(&mut existing);

            // Write to .tmp path (staged)
            let tmp_path = file_path.with_extension("enc.tmp");
            std::fs::write(&tmp_path, &new_file.envelope_bytes)?;
            staged_renames.push((tmp_path, file_path));
        }

        // P4 remainder: re-encrypt the avatar. Post-flip the avatar
        // rides the SMK, which rotation does not touch — nothing to
        // re-key. Pre-flip it migrates from the outgoing root domain to
        // the incoming one (decrypt_avatar_blob falls back to the
        // legacy SGK derivation for blobs written before the re-home).
        let avatar_path = self.0.path.join("meta/avatar.enc");
        if avatar_path.exists() && self.0.unlocked().smk.is_none() {
            let blob = std::fs::read(&avatar_path)?;
            let mut plaintext = self.0.decrypt_avatar_blob(&blob)?;
            let new_avatar_key = zeroize::Zeroizing::new(
                crate::crypto::hkdf_derive::derive_avatar_key(new_root_key.as_bytes())?,
            );
            let new_blob = crate::vault::avatar::encrypt_avatar(&new_avatar_key, &plaintext)?;
            plaintext.zeroize();
            let avatar_tmp = avatar_path.with_extension("enc.tmp");
            std::fs::write(&avatar_tmp, &new_blob)?;
            staged_renames.push((avatar_tmp, avatar_path));
        }
        drop(old_root);

        // Phase 2: Update RK canary (staged)
        let rk_canary = super::canary::create_rk_canary_with_version(
            self.0.write_envelope_version(),
            &new_root_key,
            self.0.vault_id,
            new_epoch,
        )?;
        let canary_path = self.0.path.join("meta/rk-canary.enc");
        let canary_tmp = canary_path.with_extension("enc.tmp");
        std::fs::write(&canary_tmp, &rk_canary)?;
        let canary_rename = (canary_tmp.clone(), canary_path.clone());

        // Phase 3: Write new keywrap file (staged)
        let seal_key = self.0.devkey_seal();
        let privkeys =
            match load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref()) {
                Ok(k) => k,
                Err(_) => {
                    // Cleanup staged files on error
                    for (tmp, _) in &staged_renames {
                        let _ = std::fs::remove_file(tmp);
                    }
                    let _ = std::fs::remove_file(&canary_tmp);
                    return Err(VaultError::NotFound(
                        "device private key not found for keywrap".into(),
                    )
                    .into());
                }
            };
        let x25519_public = x25519_dalek::PublicKey::from(&privkeys.x25519);
        let self_hybrid_pub = privkeys
            .hybrid
            .as_deref()
            .map(hpke_wrap::hybrid_public_from_seed)
            .transpose()?;
        let keywrap_data = super::keywrap::build_device_keywrap_json(
            Some(&self.0.path),
            self.0.device_id,
            &new_root_key,
            &x25519_public,
            self_hybrid_pub.as_deref(),
        )?;
        let keywrap_path = self
            .0
            .path
            .join(format!("meta/keywrap/{}.json", self.0.device_id));
        let keywrap_tmp = keywrap_path.with_extension("json.tmp");
        std::fs::write(
            &keywrap_tmp,
            serde_json::to_string_pretty(&keywrap_data).unwrap(),
        )?;

        // P3: wrap the new Root Key for every OTHER enrolled ADMIN device
        // so survivors unlock on next pull. S3-7b: team members are
        // deliberately skipped — handing them the Root Key would silently
        // revert the flip's core property. Their unlocks ride the SMK
        // wrap, which the rotation does not touch (the SMK is
        // root-rotation-invariant and their wraps are identity-keyed).
        let ratchet = super::pq_ratchet::PqRatchetState::load_or_default(&self.0.path)?;
        let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);
        let recipient_keys = self.0.device_manager.registry.device_recipient_keys();
        for (dev_id, dev_classic, dev_hybrid) in
            recipient_keys.into_iter().filter(|(dev_id, _, _)| {
                (*dev_id == self.0.device_id
                    || !flipped
                    || self.0.spaces().device_maps_to_admin(*dev_id))
                    && !skip_wrapping.contains(dev_id)
            })
        {
            if dev_id == self.0.device_id {
                continue;
            }
            ratchet.ensure_device_not_downgraded(&dev_id, dev_hybrid.as_deref())?;
            let dev_classic_pk = x25519_dalek::PublicKey::from(dev_classic);
            let dev_data = super::keywrap::build_device_keywrap_json(
                Some(&self.0.path),
                dev_id,
                &new_root_key,
                &dev_classic_pk,
                dev_hybrid.as_deref(),
            )?;
            let dev_path = self.0.path.join(format!("meta/keywrap/{dev_id}.json"));
            let dev_tmp = dev_path.with_extension("json.tmp");
            std::fs::write(&dev_tmp, serde_json::to_string_pretty(&dev_data).unwrap())?;
            staged_renames.push((dev_tmp, dev_path));
        }

        // Phase 4: Atomic commit - rename all .tmp -> final
        // Order matters for crash safety: ciphers first, canary second, keywrap last.
        // If crash occurs mid-way, .rotation-pending marker enables recovery.
        // 1. Commit all cipher files first (the bulk of the data)
        for (tmp, final_path) in &staged_renames {
            std::fs::rename(tmp, final_path)?;
        }
        // 2. Commit RK canary (signals new root key is active)
        std::fs::rename(&canary_rename.0, &canary_rename.1)?;
        // 3. Commit keywrap last (point of no return)
        std::fs::rename(&keywrap_tmp, &keywrap_path)?;

        // Read folders/tags/profile/settings/generator history with OLD root
        // key before swap (P4: settings and generator history joined the
        // coverage set — both are root-key-derived and unreadable after the
        // swap without an explicit re-encrypt).
        // P4: these reads PROPAGATE failures -- `.ok()` silently skipped an
        // artifact whose read failed, stranding it at the old epoch after the
        // swap with no error reported. Missing files already return
        // Ok(empty) inside the readers; `.ok()` is not needed.
        let old_folders = self.0.ciphers().list_folders()?;
        let old_tags = self.0.ciphers().list_tags()?;
        let old_profile = self.0.load_profile()?;
        let old_activity = self.0.load_activity_enc()?;
        let old_settings = self.0.get_settings()?;
        let old_generator = self.0.ciphers().load_generator_history()?;
        // S1a-3: the address book is RootKey-derived — read pre-swap.
        let old_contacts = self.0.peers().load_contacts()?;
        // S2 IS-4b: the outbox registries are RootKey-derived — read
        // pre-swap, re-encrypt under the new outbox key post-swap.
        let old_outboxes = self.0.peers().outbox_list()?;
        let old_links = self.0.peers().outbox_links()?;
        let old_templates = self.0.peers().templates_list()?;
        // S3-1 rotation coverage: decrypt collection content keys with the
        // outgoing SGK before the swap (rewrapped post-swap).
        let old_collection_keys = crate::vault::collections::collect_content_keys(
            &self.0.path,
            self.0.unlocked().sgk()?,
        )?;
        // S3-7a: open the SMK with the OUTGOING root (the store is sealed
        // under it). Any failure means no usable SMK rides this rotation:
        // unprepared (NotFound) or already-dead (damaged by a previous
        // crashed rotation). Neither may wedge the rotation itself:
        // prepare re-mints and re-wraps everyone, so skipping is the
        // convergent choice.
        let old_space_smk =
            crate::vault::space_meta::open_store(&self.0.path, self.0.unlocked().root()?).ok();
        // Outgoing root, captured pre-swap: the kit rewrap must verify
        // the kit's root_check against the root the kit was sealed
        // under, not the post-swap state.
        let outgoing_root = self.0.unlocked().root()?.clone();
        // Device names are settings-enc-sealed: capture them pre-swap so
        // the post-swap rewrite does not read the old file under the
        // new key.
        let old_device_names = self.0.stored_device_names()?;
        let old_p2p_node_ids = self.0.stored_p2p_node_ids()?;
        let old_p2p_enabled_map = self.0.stored_p2p_enabled_map()?;
        // Refuse a tampered kit BEFORE the point of no return: the
        // post-commit rewrap would otherwise fail with the rotation
        // marker armed (the vault wedged until finalize).
        if crate::vault::recovery_kit::kit_exists(&self.0.path)? {
            let kit = crate::vault::recovery_kit::load_kit(&self.0.path)?
                .ok_or_else(|| VaultError::Corrupt("recovery kit vanished mid-rotation".into()))?;
            crate::vault::recovery_kit::verify_root_check(&outgoing_root, &kit)?;
        }
        // S1b-1: the activity log rides the meta IKM — read pre-swap.
        // Local-only per-device file: an unreadable log (key-source
        // transition) reads as empty; the post-swap save re-seals it.
        let old_events = crate::vault::events::load(
            &self.0.path,
            self.0.vault_id,
            &self.0.unlocked().meta_ikm(),
        )
        .unwrap_or_default();
        // S4-2 rotation coverage: group keys ride the same pre-swap read
        // (gk_wrapped is SGK-epoch-sealed; gkwraps and ckwraps are
        // identity/GK-keyed and rotation-invariant).
        let old_group_keys =
            crate::vault::groups::collect_group_keys(&self.0.path, self.0.unlocked().sgk()?)?;

        // Phase 5: Swap Root Key and update epoch via DeviceManager lifecycle
        match &mut self.0.state {
            VaultState::Unlocked(u) => {
                if let Some(mut k) = u.root_key.take() {
                    k.zeroize();
                }
                u.root_key = Some(new_root_key.clone());
                if let Some(mut k) = u.space_group_key.take() {
                    k.zeroize();
                }
                u.space_group_key =
                    Some(crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(
                        &new_root_key,
                        new_epoch,
                    ));
                u.current_epoch = new_epoch;
                u.item_keys.clear();
            }
            VaultState::Locked => return Err(VaultError::Locked.into()),
        }

        // H4 fix: proper epoch lifecycle through DeviceManager
        // Clean transition: old ACTIVE -> new ACTIVE (single-device shortcut)
        self.0
            .device_manager
            .single_device_commit_rotation(new_epoch)?;

        // Fire observer hook
        if let Some(vp) = self.0.vault_path_as_ref() {
            self.0
                .device_manager
                .notify_rotation_committed(new_epoch, vp);
        }

        // Re-encrypt folders/tags/profile/settings/generator history with the
        // NEW root key. P4: failures PROPAGATE — a silent failure here
        // stranded the artifact at the old epoch, unreadable after the swap.
        // On failure the .rotation-pending marker is intentionally left in
        // place (the guard is not disarmed on error paths below): the vault
        // stays flagged incomplete until finalize_rotation reconciles.
        self.0.ciphers().save_folders(&old_folders)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let index = crate::vault::manifest::TagIndex {
            tags: old_tags,
            updated_at: now,
        };
        self.0.ciphers().save_tags_enc(&index)?;
        self.0.save_profile(&old_profile)?;
        self.0.save_activity_enc(&old_activity)?;
        self.0.write_settings_with_names(
            &old_settings,
            if old_device_names.is_empty() {
                None
            } else {
                Some(old_device_names)
            },
            if old_p2p_node_ids.is_empty() {
                None
            } else {
                Some(old_p2p_node_ids)
            },
            (!old_p2p_enabled_map.is_empty()).then_some(old_p2p_enabled_map.clone()),
        )?;
        self.0.ciphers().save_generator_history(&old_generator)?;
        // S1a-3: address book re-encrypted under the new contacts key.
        self.0.peers().save_contacts(&old_contacts)?;
        // S2 IS-4b: outbox registries re-encrypted under the new key.
        crate::vault::outbox::save_owner_registry(
            &self.0.path,
            &*self.0.peers().outbox_key()?,
            &old_outboxes,
        )?;
        crate::vault::outbox::save_links(&self.0.path, &*self.0.peers().outbox_key()?, &old_links)?;
        crate::vault::templates::save_templates(
            &self.0.path,
            self.0.unlocked().root()?.as_bytes(),
            &old_templates,
        )?;
        crate::vault::collections::rewrap_from_plaintexts(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &old_collection_keys,
        )?;
        // S3-7a: re-seal the space store under the new root. P4 rule:
        // failures propagate (a skipped reseal orphans the SMK).
        if let Some(smk) = &old_space_smk {
            crate::vault::space_meta::reseal_store(&self.0.path, self.0.unlocked().root()?, smk)?;
        }
        // S4-2: re-seal every group key under the NEW SGK epoch.
        crate::vault::groups::rewrap_group_keys(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &old_group_keys,
        )?;
        // S1b-1: activity log re-encrypted under the new events key.
        crate::vault::events::save(
            &self.0.path,
            self.0.vault_id,
            &self.0.unlocked().meta_ikm(),
            self.0.unlocked().current_epoch,
            &old_events,
        )?;

        // Legacy contact coverage: re-seal the owner store and the armed
        // kit's layer blob under the NEW root (no-op when not armed).
        // Runs BEFORE the rotation state is cleared: any failure here
        // propagates with the .rotation-pending marker still on disk.
        crate::legacy::rewrap_after_rotation(
            &self.0.path,
            outgoing_root.as_bytes(),
            new_root_key.as_bytes(),
            new_epoch,
            &self.0.device_id.to_string(),
        )?;

        // H4 fix: re-wrap recovery key with new Root Key (propagate error)
        KeyLifecycleView::rewrap_recovery_key(&self.0.path, &new_root_key)?;
        // S4-7: the Space Recovery Kit's phrase must keep working after
        // a rotation — rewrap to the NEW root (absent kit is a no-op).
        crate::vault::recovery_kit::rewrap_kit(&self.0.path, &outgoing_root, &new_root_key)?;

        // Success: only now clear the rotation state. Every fallible step
        // above propagated its error while the guard was still armed, so a
        // failure leaves the marker on disk and the next open warns that the
        // rotation did not complete cleanly.
        _guard.disarm();
        std::fs::remove_file(self.0.path.join("meta/.rotation-pending"))?;

        Ok(skipped_entries)
    }

    ///
    /// Generates a new Root Key, wraps it for all enrolled devices,
    /// and transitions the epoch to ROTATING.
    ///
    /// After calling this, the caller should:
    /// Revoke a device and perform full root key rotation.
    ///
    /// This is the correct entry point for device revocation. It:
    /// 1. Validates all preconditions (unlocked, not self, privkey readable)
    /// 2. Writes crash-recovery marker
    /// 3. Removes the target device from the registry and generates new Root Key
    /// 4. Re-encrypts all ciphers (active + trash) and attachments with the new key
    /// 5. Updates the RK canary
    /// 6. Writes a new keywrap file for this device
    /// 7. Updates in-memory state
    /// 8. Cleans up the revoked device's keywrap
    ///
    /// Cannot revoke self. Use force-evict from another device for that.
    /// Requires unlocked vault.
    pub fn revoke_device_and_rekey(
        &mut self,
        target_device_id: Uuid,
    ) -> Result<crate::device_manager::RevokeDeviceResult, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        // Same quorum class as removal: revoking a device rotates the
        // Root Key, so it must not become the threshold bypass.
        self.0.spaces().quorum_gate(
            "device_revoke",
            &serde_json::json!({ "device_id": target_device_id }),
        )?;
        if target_device_id == self.0.device_id {
            return Err(VaultError::InvalidOperation(
                "cannot revoke the current device. Use force-evict from another device.".into(),
            )
            .into());
        }

        let old_epoch = match &self.0.state {
            VaultState::Unlocked(u) => u.current_epoch,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        // ── Precheck: validate privkey accessible BEFORE any irreversible change ──
        let seal_key = self.0.devkey_seal();
        let privkeys = load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())?;

        // ── Write crash-recovery marker and setup cleanup guard ──
        let pending_marker = self.0.path.join("meta/.rotation-pending");
        let pending_data = serde_json::json!({
            "old_epoch": old_epoch,
            "new_epoch": old_epoch + 1,
        });
        std::fs::write(
            &pending_marker,
            serde_json::to_string_pretty(&pending_data).unwrap(),
        )?;
        let _ = set_owner_only(&pending_marker);
        let mut _guard = RotationGuard::new(&self.0.path);

        // ── Commit: revoke in registry and get new root key ──
        let mut result = self
            .0
            .device_manager
            .revoke_device_and_rotate(target_device_id, self.0.device_id)?;
        let new_root_key = result
            .new_root_key
            .as_ref()
            .ok_or_else(|| VaultError::Corrupt("revoke returned no new root key".into()))?
            .clone();
        let new_epoch = result.new_epoch;

        // ── Clone old root key once (borrow-safe for loop) ──
        let old_root = match &self.0.state {
            VaultState::Unlocked(u) => u.root()?.clone(),
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        // ── Re-encrypt all ciphers (active + trash) and attachments to .tmp ──
        let active_ids = self.0.ciphers().list_cipher_ids()?;
        let trash_ids = self.0.ciphers().list_trash_ids()?;
        let all_ids: Vec<(Uuid, bool)> = active_ids
            .iter()
            .map(|id| (*id, false))
            .chain(trash_ids.iter().map(|id| (*id, true)))
            .collect();

        // S3-7c: domain-aware (mirrors rotate_root_key — the flat-only
        // path build skipped collection-scoped ciphers).
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let mut staged_renames: Vec<(PathBuf, PathBuf)> = Vec::new();
        for (cipher_id, is_trash) in &all_ids {
            let file_path = if *is_trash {
                self.0.ciphers().trash_file_path(*cipher_id)
            } else {
                self.0.ciphers().cipher_file_path(*cipher_id)
            };
            let Some(file_path) = file_path else {
                continue;
            };
            let envelope_bytes = std::fs::read(&file_path)?;
            let file = cipher::CipherFile {
                id: *cipher_id,
                envelope_bytes,
            };

            let (old_item_key, new_item_key) = self.0.ciphers().rotation_item_keys(
                unlocked,
                &old_root,
                &file_path,
                &file,
                old_epoch,
                new_epoch,
                &new_root_key,
            )?;
            // Same corrupt-entry skip as the twin loop above: one garbage
            // file must not brick a removal's rotation.
            let mut existing = match self
                .0
                .ciphers()
                .ensure_item_schema_writable(unlocked, &file_path, &file)
                .and_then(|()| {
                    self.0
                        .ciphers()
                        .try_decrypt_cipher_at(unlocked, &file_path, &file)
                }) {
                Ok(c) => c,
                Err(e) => {
                    // Bytes-level rewrap for entries this build cannot
                    // parse: a newer client's kind must still move to the
                    // new epoch, because a revoked device keeps every old
                    // key. True corruption still skips loudly.
                    if let Err(rewrap_err) = self.0.ciphers().rewrap_unknown_kind_cipher(
                        &file_path,
                        &file,
                        &old_item_key,
                        &new_item_key,
                        new_epoch,
                        &mut staged_renames,
                    ) {
                        eprintln!(
                            "rotation: entry {} stayed at the old key: parse ({e}), rewrap ({rewrap_err})",
                            file_path.display()
                        );
                    }
                    // The rewrap staged the entry and its attachments; the
                    // parsed-path body must not run for it either way.
                    continue;
                }
            };
            let mut pin_updates: Vec<(usize, String)> = Vec::new();
            for (attach_idx, attach_meta) in existing.attachments.iter().enumerate() {
                // Validate the id before it touches a path: meta rides
                // the shared sync row, so a traversal-shaped id must
                // fail here, not probe the filesystem.
                let attach_uuid: Uuid = attach_meta
                    .id
                    .parse()
                    .map_err(|e| VaultError::Corrupt(format!("attachment id not a uuid: {e}")))?;
                let attach_dir = self
                    .0
                    .path
                    .join("entries")
                    .join(cipher_id.to_string())
                    .join("attachments");
                let attach_path = attach_dir.join(format!("{}.enc", attach_uuid));
                if !attach_path.exists() {
                    continue;
                }
                let enc_blob = std::fs::read(&attach_path)?;
                let mut plaintext = crate::vault::attachment::decrypt_attachment(
                    self.0.vault_id,
                    *cipher_id,
                    attach_uuid,
                    old_item_key.as_bytes(),
                    &enc_blob,
                )?;
                let env_version = self.0.write_envelope_version();
                let new_enc = crate::vault::attachment::encrypt_attachment_with_version(
                    env_version,
                    self.0.vault_id,
                    *cipher_id,
                    attach_uuid,
                    new_item_key.as_bytes(),
                    &plaintext,
                    new_epoch,
                    existing.update_seq,
                )?;
                plaintext.zeroize();
                pin_updates.push((attach_idx, crate::vault::attachment::blob_sha256(&new_enc)));
                let attach_tmp = attach_path.with_extension("enc.tmp");
                std::fs::write(&attach_tmp, &new_enc)?;
                staged_renames.push((attach_tmp, attach_path));
            }

            // B3: key rotation is a hash-pin update event — the rotated
            // ciphertext bytes are new, so the pin must track them or
            // every later download fails verification.
            for (i, pin) in pin_updates {
                existing.attachments[i].blob_sha256 = pin;
            }

            let input = CipherInput {
                name: existing.name.clone(),
                folder_id: existing.folder_id,
                collection_id: None,
                kind: existing.kind.clone(),
                favorite: existing.favorite,
                reprompt: existing.reprompt,
                notes: existing.notes.clone(),
                custom_fields: existing.custom_fields.clone(),
                created_at: Some(existing.created_at),
                password_history: existing.password_history.clone(),
                attachments: existing.attachments.clone(),
                archived: existing.archived,
                tags: existing.tags.clone(),
            };

            let env_version = self.0.write_envelope_version();
            let new_file = cipher::encrypt_cipher_with_version(
                env_version,
                self.0.vault_id,
                *cipher_id,
                &input,
                &new_item_key,
                new_epoch,
                existing.update_seq,
            )?;

            // Zeroize decrypted plaintext after use (B-5: shared helper so
            // rotate_root_key and revoke_device_and_rekey cannot drift).
            zeroize_decrypted_cipher(&mut existing);

            let tmp_path = file_path.with_extension("enc.tmp");
            std::fs::write(&tmp_path, &new_file.envelope_bytes)?;
            staged_renames.push((tmp_path, file_path));
        }
        drop(old_root);

        // P4 remainder: re-encrypt the avatar. Post-flip the avatar
        // rides the SMK, which rotation does not touch — nothing to
        // re-key. Pre-flip it migrates from the outgoing root domain to
        // the incoming one (decrypt_avatar_blob falls back to the
        // legacy SGK derivation for blobs written before the re-home).
        let avatar_path = self.0.path.join("meta/avatar.enc");
        if avatar_path.exists() && self.0.unlocked().smk.is_none() {
            let blob = std::fs::read(&avatar_path)?;
            let mut plaintext = self.0.decrypt_avatar_blob(&blob)?;
            let new_avatar_key = zeroize::Zeroizing::new(
                crate::crypto::hkdf_derive::derive_avatar_key(new_root_key.as_bytes())?,
            );
            let new_blob = crate::vault::avatar::encrypt_avatar(&new_avatar_key, &plaintext)?;
            plaintext.zeroize();
            let avatar_tmp = avatar_path.with_extension("enc.tmp");
            std::fs::write(&avatar_tmp, &new_blob)?;
            staged_renames.push((avatar_tmp, avatar_path));
        }

        // ── Update RK canary (staged) ──
        let rk_canary = super::canary::create_rk_canary_with_version(
            self.0.write_envelope_version(),
            &new_root_key,
            self.0.vault_id,
            new_epoch,
        )?;
        let canary_path = self.0.path.join("meta/rk-canary.enc");
        let canary_tmp = canary_path.with_extension("enc.tmp");
        std::fs::write(&canary_tmp, &rk_canary)?;

        // ── Write keywrap for current device (staged) ──
        let x25519_public = x25519_dalek::PublicKey::from(&privkeys.x25519);
        let self_hybrid_pub = privkeys
            .hybrid
            .as_deref()
            .map(hpke_wrap::hybrid_public_from_seed)
            .transpose()?;
        let keywrap_data = super::keywrap::build_device_keywrap_json(
            Some(&self.0.path),
            self.0.device_id,
            &new_root_key,
            &x25519_public,
            self_hybrid_pub.as_deref(),
        )?;
        let keywrap_path = self
            .0
            .path
            .join(format!("meta/keywrap/{}.json", self.0.device_id));
        let keywrap_tmp = keywrap_path.with_extension("json.tmp");
        std::fs::write(
            &keywrap_tmp,
            serde_json::to_string_pretty(&keywrap_data).unwrap(),
        )?;

        // ── Atomic commit: rename all .tmp -> final ──
        for (tmp, final_path) in &staged_renames {
            std::fs::rename(tmp, final_path)?;
        }
        std::fs::rename(&canary_tmp, &canary_path)?;
        std::fs::rename(&keywrap_tmp, &keywrap_path)?;

        // ── Remove revoked device's keywrap file ──
        let revoked_keywrap = self
            .0
            .path
            .join(format!("meta/keywrap/{target_device_id}.json"));
        let _ = std::fs::remove_file(&revoked_keywrap);
        super::min_version::resign_if_signed_by(
            &self.0.path,
            target_device_id,
            self.0.device_id,
            &privkeys.ed25519,
        )?;

        // Read folders/tags/profile/settings/generator history with OLD root
        // key before swap (P4: settings and generator history joined the
        // coverage set — both are root-key-derived and unreadable after the
        // swap without an explicit re-encrypt).
        // P4: these reads PROPAGATE failures -- `.ok()` silently skipped an
        // artifact whose read failed, stranding it at the old epoch after the
        // swap with no error reported. Missing files already return
        // Ok(empty) inside the readers; `.ok()` is not needed.
        let old_folders = self.0.ciphers().list_folders()?;
        let old_tags = self.0.ciphers().list_tags()?;
        let old_profile = self.0.load_profile()?;
        let old_activity = self.0.load_activity_enc()?;
        let old_settings = self.0.get_settings()?;
        let old_generator = self.0.ciphers().load_generator_history()?;
        // S1a-3: the address book is RootKey-derived — read pre-swap.
        let old_contacts = self.0.peers().load_contacts()?;
        // S2 IS-4b: the outbox registries are RootKey-derived — read
        // pre-swap, re-encrypt under the new outbox key post-swap.
        let old_outboxes = self.0.peers().outbox_list()?;
        let old_links = self.0.peers().outbox_links()?;
        let old_templates = self.0.peers().templates_list()?;
        // S3-1 rotation coverage: decrypt collection content keys with the
        // outgoing SGK before the swap (rewrapped post-swap).
        let old_collection_keys = crate::vault::collections::collect_content_keys(
            &self.0.path,
            self.0.unlocked().sgk()?,
        )?;
        // S3-7a: open the SMK with the OUTGOING root (the store is sealed
        // under it). Any failure means no usable SMK rides this rotation:
        // unprepared (NotFound) or already-dead (damaged by a previous
        // crashed rotation). Neither may wedge the rotation itself:
        // prepare re-mints and re-wraps everyone, so skipping is the
        // convergent choice.
        let old_space_smk =
            crate::vault::space_meta::open_store(&self.0.path, self.0.unlocked().root()?).ok();
        // Outgoing root, captured pre-swap: the kit rewrap must verify
        // the kit's root_check against the root the kit was sealed
        // under, not the post-swap state.
        let outgoing_root = self.0.unlocked().root()?.clone();
        // Device names are settings-enc-sealed: capture them pre-swap so
        // the post-swap rewrite does not read the old file under the
        // new key.
        let old_device_names = self.0.stored_device_names()?;
        let old_p2p_node_ids = self.0.stored_p2p_node_ids()?;
        let old_p2p_enabled_map = self.0.stored_p2p_enabled_map()?;
        // Refuse a tampered kit BEFORE the point of no return: the
        // post-commit rewrap would otherwise fail with the rotation
        // marker armed (the vault wedged until finalize).
        if crate::vault::recovery_kit::kit_exists(&self.0.path)? {
            let kit = crate::vault::recovery_kit::load_kit(&self.0.path)?
                .ok_or_else(|| VaultError::Corrupt("recovery kit vanished mid-rotation".into()))?;
            crate::vault::recovery_kit::verify_root_check(&outgoing_root, &kit)?;
        }
        // S1b-1: the activity log rides the meta IKM — read pre-swap.
        // Local-only per-device file: an unreadable log (key-source
        // transition) reads as empty; the post-swap save re-seals it.
        let old_events = crate::vault::events::load(
            &self.0.path,
            self.0.vault_id,
            &self.0.unlocked().meta_ikm(),
        )
        .unwrap_or_default();
        // S4-2 rotation coverage: group keys ride the same pre-swap read
        // (gk_wrapped is SGK-epoch-sealed; gkwraps and ckwraps are
        // identity/GK-keyed and rotation-invariant).
        let old_group_keys =
            crate::vault::groups::collect_group_keys(&self.0.path, self.0.unlocked().sgk()?)?;

        // ── Update in-memory state ──
        match &mut self.0.state {
            VaultState::Unlocked(u) => {
                if let Some(mut k) = u.root_key.take() {
                    k.zeroize();
                }
                u.root_key = Some(new_root_key.clone());
                if let Some(mut k) = u.space_group_key.take() {
                    k.zeroize();
                }
                u.space_group_key =
                    Some(crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(
                        &new_root_key,
                        new_epoch,
                    ));
                u.current_epoch = new_epoch;
                u.item_keys.clear();
            }
            VaultState::Locked => return Err(VaultError::Locked.into()),
        }

        // Zeroize new root key in result (callers only need metadata)
        result.new_root_key = None;

        self.0.sync_registry_from_device_manager();

        if let Some(vp) = self.0.vault_path_as_ref() {
            self.0
                .device_manager
                .notify_rotation_committed(new_epoch, vp);
        }

        // Re-encrypt folders/tags/profile/settings/generator history with the
        // NEW root key. P4: failures PROPAGATE — a silent failure here
        // stranded the artifact at the old epoch, unreadable after the swap.
        // On failure the .rotation-pending marker is intentionally left in
        // place (the guard is not disarmed on error paths below): the vault
        // stays flagged incomplete until finalize_rotation reconciles.
        self.0.ciphers().save_folders(&old_folders)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let index = crate::vault::manifest::TagIndex {
            tags: old_tags,
            updated_at: now,
        };
        self.0.ciphers().save_tags_enc(&index)?;
        self.0.save_profile(&old_profile)?;
        self.0.save_activity_enc(&old_activity)?;
        self.0.write_settings_with_names(
            &old_settings,
            if old_device_names.is_empty() {
                None
            } else {
                Some(old_device_names)
            },
            if old_p2p_node_ids.is_empty() {
                None
            } else {
                Some(old_p2p_node_ids)
            },
            (!old_p2p_enabled_map.is_empty()).then_some(old_p2p_enabled_map.clone()),
        )?;
        self.0.ciphers().save_generator_history(&old_generator)?;
        // S1a-3: address book re-encrypted under the new contacts key.
        self.0.peers().save_contacts(&old_contacts)?;
        // S2 IS-4b: outbox registries re-encrypted under the new key.
        crate::vault::outbox::save_owner_registry(
            &self.0.path,
            &*self.0.peers().outbox_key()?,
            &old_outboxes,
        )?;
        crate::vault::outbox::save_links(&self.0.path, &*self.0.peers().outbox_key()?, &old_links)?;
        crate::vault::templates::save_templates(
            &self.0.path,
            self.0.unlocked().root()?.as_bytes(),
            &old_templates,
        )?;
        crate::vault::collections::rewrap_from_plaintexts(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &old_collection_keys,
        )?;
        // S3-7a: re-seal the space store under the new root. P4 rule:
        // failures propagate (a skipped reseal orphans the SMK).
        if let Some(smk) = &old_space_smk {
            crate::vault::space_meta::reseal_store(&self.0.path, self.0.unlocked().root()?, smk)?;
        }
        // S4-2: re-seal every group key under the NEW SGK epoch.
        crate::vault::groups::rewrap_group_keys(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &old_group_keys,
        )?;
        // S1b-1: activity log re-encrypted under the new events key.
        crate::vault::events::save(
            &self.0.path,
            self.0.vault_id,
            &self.0.unlocked().meta_ikm(),
            self.0.unlocked().current_epoch,
            &old_events,
        )?;

        // Legacy contact coverage: re-seal the owner store and the armed
        // kit's layer blob under the NEW root (no-op when not armed).
        // Runs BEFORE the rotation state is cleared: any failure here
        // propagates with the .rotation-pending marker still on disk.
        crate::legacy::rewrap_after_rotation(
            &self.0.path,
            outgoing_root.as_bytes(),
            new_root_key.as_bytes(),
            new_epoch,
            &self.0.device_id.to_string(),
        )?;

        // H4 fix: re-wrap recovery key with new Root Key (propagate error)
        KeyLifecycleView::rewrap_recovery_key(&self.0.path, &new_root_key)?;
        // S4-7: the Space Recovery Kit's phrase must keep working after
        // a rotation — rewrap to the NEW root (absent kit is a no-op).
        crate::vault::recovery_kit::rewrap_kit(&self.0.path, &outgoing_root, &new_root_key)?;

        // Success: only now clear the rotation state (same ordering rationale
        // as rotate_root_key — the marker must survive any failure).
        _guard.disarm();
        std::fs::remove_file(&pending_marker)?;

        Ok(result)
    }

    /// Finalize a rotation after quorum is reached (or single-device self-ack).
    ///
    /// This method:
    /// 1. Records a self-ack for single-device scenarios
    /// 2. Commits the rotation if quorum is reached
    ///
    /// Returns true if the rotation was committed.
    pub fn finalize_rotation(&mut self) -> Result<bool, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }

        let _epoch = self.0.device_manager.current_epoch();
        let tx_ref = self.0.device_manager.pending_transaction();
        let tx = match tx_ref {
            Some(tx) => tx,
            None => return Err(VaultError::Corrupt("no pending rotation".into()).into()),
        };

        // Build self-ack: sign with this device's Ed25519 key
        let txn_hash = crate::device_manager::compute_txn_hash(tx);

        let sign_input =
            crate::device_manager::build_ack_sign_input(tx.new_epoch, &self.0.device_id, &txn_hash);

        // B6c: cache-first like record_integrity, so a security-key
        // survivor finalizes without a second tap in a warm session.
        let signing_key = match cached_device_signing_key(&self.0.path, self.0.device_id) {
            Some(key) => key,
            None => {
                let seal_key = self.0.devkey_seal();
                let privkeys =
                    load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())?;
                cache_device_signing_key(&self.0.path, self.0.device_id, &privkeys);
                privkeys.ed25519
            }
        };

        let ack_sig = signature::sign(&signing_key, &sign_input)?;

        let ack = crate::device_manager::RotationAck {
            epoch: tx.new_epoch,
            device_id: self.0.device_id,
            txn_hash: txn_hash.clone(),
            signature: ack_sig.to_bytes().to_vec(),
        };

        self.0.device_manager.record_ack(ack)
    }
}

impl<'a> KeyLifecycleView<'a> {
    /// Everything a master-password change writes, minus the in-memory
    /// key commit: the runtime runs this OFF the vault lock so the chip
    /// taps never pin other vault operations, then applies the returned
    /// keys under a short write lock.
    pub fn change_master_password_files(
        vault_path: &std::path::Path,
        vault_id: Uuid,
        device_id: Uuid,
        kdf_params: &crate::types::KdfParams,
        root_key: &RootKey,
        old_password: &str,
        new_password: &str,
    ) -> Result<MasterDerivationPair, BaluardError> {
        // Step 1: Verify old password
        let old_kek = kdf::derive_kek(old_password, kdf_params)?;
        let old_session_key = hkdf_derive::derive_session_key(&old_kek)?;
        let old_devkey_seal = hkdf_derive::derive_devkey_seal_key(&old_kek)?;
        let canary_data =
            std::fs::read(vault_path.join("meta/kek-canary.enc")).map_err(|e| match e.kind() {
                std::io::ErrorKind::NotFound => VaultError::Corrupt(
                    "kek canary is missing; vault metadata is incomplete".into(),
                ),
                _ => VaultError::Metadata(format!("reading kek canary: {e}")),
            })?;
        super::canary::verify_kek_canary(&old_session_key, &canary_data)
            .map_err(|_| VaultError::Corrupt("old master password incorrect".into()))?;

        // C1 pre-check: the sealed devkey file must open under the OLD
        // seal key BEFORE we rotate anything, otherwise a later failure
        // would leave a file the next unlock cannot open (lockout). This
        // open is shared with Step 4 below (M2: on a PerUse seal every
        // extra open is another tap).
        let devkey_path = vault_path.join("meta/device-privkey.json");
        let (privkey_inner, hw_ck) = crate::vault::device_privkey::read_privkey_file_with_ck(
            &devkey_path,
            Some(&old_devkey_seal),
        )?;
        let privkeys = parse_privkey_json(&privkey_inner)?;
        cache_device_signing_key(vault_path, device_id, &privkeys);

        // Step 2: Derive new KEK with existing KDF params
        let new_kek = kdf::derive_kek(new_password, kdf_params)?;
        let new_session_key = hkdf_derive::derive_session_key(&new_kek)?;

        // Step 4: device private key for the HPKE re-wrap — opened once
        // above (the sealed open IS the pre-check).
        let x25519_public = x25519_dalek::PublicKey::from(&privkeys.x25519);
        let hybrid_public = privkeys
            .hybrid
            .as_deref()
            .map(hpke_wrap::hybrid_public_from_seed)
            .transpose()?;
        let keywrap_data = super::keywrap::build_device_keywrap_json(
            Some(vault_path),
            device_id,
            root_key,
            &x25519_public,
            hybrid_public.as_deref(),
        )?;
        let keywrap_path = vault_path.join(format!("meta/keywrap/{}.json", device_id));
        let original_keywrap = std::fs::read(&keywrap_path)?;
        let keywrap_json = serde_json::to_string_pretty(&keywrap_data).unwrap();
        let canary_path = vault_path.join("meta/kek-canary.enc");
        let new_canary = if canary_path.exists() {
            Some(super::canary::create_kek_canary(
                &new_session_key,
                vault_id,
            )?)
        } else {
            None
        };

        // Hardware taps happen before any write. If a later metadata write
        // fails, restore the old seal so the old password still opens the vault.
        let new_devkey_seal = hkdf_derive::derive_devkey_seal_key(&new_kek)?;
        let original_devkey = std::fs::read(&devkey_path)?;
        // rotate_seal_key also rebinds the identity artifacts (member seed
        // + identity.enc); snapshot them for the same rollback.
        let identity_snapshot = identity_artifact_snapshots(vault_path, device_id);
        match crate::vault::device_privkey::file_kind(&devkey_path) {
            crate::vault::device_privkey::PrivkeyFileKind::SealedHw => {
                crate::vault::device_privkey::rotate_seal_key_with_inner(
                    &devkey_path,
                    &privkey_inner,
                    hw_ck.as_ref().ok_or_else(|| {
                        VaultError::Metadata(
                            "hw-sealed devkey opened without its content key".into(),
                        )
                    })?,
                    &new_devkey_seal,
                    Some(device_id),
                )?;
            }
            _ => {
                crate::vault::device_privkey::rotate_seal_key(
                    &devkey_path,
                    &old_devkey_seal,
                    &new_devkey_seal,
                    Some(device_id),
                )?;
            }
        }
        let restore_devkey = || {
            let _ = super::write_vault_file(&devkey_path, &original_devkey);
            for (path, bytes) in &identity_snapshot {
                let _ = super::write_vault_file(path, bytes);
            }
        };

        // Step 5: write the prepared keywrap and canary.
        if let Err(error) = super::write_vault_file(&keywrap_path, keywrap_json.as_bytes()) {
            restore_devkey();
            return Err(error.into());
        }

        if let Some(canary_bytes) = new_canary
            && let Err(error) = super::write_vault_file(&canary_path, &canary_bytes)
        {
            let _ = super::write_vault_file(&keywrap_path, &original_keywrap);
            restore_devkey();
            return Err(error.into());
        }

        let _ = crate::vault::device_privkey::write_device_id(vault_path, device_id);

        // Step 8: Disable old biometric secret (it stores the old password)
        // Caller should re-enable biometric with the new password after this.
        // Scoped to this vault's vault_id so other vaults' Quick Unlock is
        // untouched. Log on failure: stale secret will cause canary mismatch
        // on next biometric unlock, which is self-correcting (user falls
        // back to manual password entry).
        if let Err(e) = crate::biometric::disable(&vault_id.to_string()) {
            eprintln!("warning: failed to disable biometric after password change: {e}");
        }

        Ok((new_session_key, new_devkey_seal))
    }

    /// Migrate plaintext metadata files to encrypted format.
    /// Inspect the vault's post-quantum rollout state across enrolled devices,
    /// including mixed-fleet grace period tracking (14 days default).
    pub fn pq_fleet_status(&self) -> Result<PqFleetStatus, BaluardError> {
        let mut classic_device_ids = Vec::new();
        let mut hybrid_device_ids = Vec::new();
        for (id, entry) in &self.0.device_manager.registry.devices {
            if entry
                .hybrid_encryption_public_key
                .as_deref()
                .and_then(super::pq_ratchet::decode_hybrid_pubkey_hex)
                .is_some()
            {
                hybrid_device_ids.push(*id);
            } else {
                classic_device_ids.push(*id);
            }
        }
        classic_device_ids.sort();
        hybrid_device_ids.sort();

        let ratchet = super::pq_ratchet::PqRatchetState::load_or_default(&self.0.path)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let grace_started_at = ratchet.hybrid_started_at;
        let grace_elapsed_secs = grace_started_at
            .map(|start| now.saturating_sub(start))
            .unwrap_or(0);
        let all_hybrid = classic_device_ids.is_empty();
        let grace_expired = !all_hybrid && grace_elapsed_secs >= PQ_MIXED_FLEET_GRACE_SECS;
        let min_client_version_stamped = self
            .0
            .path
            .join(super::min_version::MIN_CLIENT_VERSION_FILE)
            .exists();

        Ok(PqFleetStatus {
            all_hybrid,
            vault_format_version: self.0.write_envelope_version(),
            classic_device_ids,
            hybrid_device_ids,
            grace_started_at,
            grace_period_secs: PQ_MIXED_FLEET_GRACE_SECS,
            grace_elapsed_secs,
            grace_expired,
            min_client_version_stamped,
        })
    }

    /// Backwards-compatible wrapper for [`Self::migrate_vault_to_v4`].
    pub fn migrate_vault_to_v3(&self) -> Result<usize, BaluardError> {
        self.migrate_vault_to_v4()
    }

    /// Transparently migrate v1, v2, and v3 envelopes to `BALUARD_VERSION` (v4),
    /// and stamp `meta/min-client-version.json` once the vault is ready for v4.
    ///
    /// When the vault is still in mixed-fleet coexistence (classic-only devices
    /// remain enrolled and no v4 floor is stamped), git-tracked envelopes stay on
    /// v3 so older clients continue operating without interruption.
    pub fn migrate_vault_to_v4(&self) -> Result<usize, BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let mut git_migrated: usize = 0;

        // 1. Device-local sealed privkey (not git-tracked).
        let devkey_path = self.0.path.join("meta/device-privkey.json");
        if crate::vault::device_privkey::file_kind(&devkey_path)
            == crate::vault::device_privkey::PrivkeyFileKind::Sealed
            && let Ok(raw) = std::fs::read(&devkey_path)
            && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&raw)
            && let Some(enc_b64) = v["envelope"].as_str()
            && let Ok(env_bytes) = base64::engine::general_purpose::STANDARD.decode(enc_b64)
            && let Ok(env) = crate::vault::envelope::deserialize(&env_bytes)
            && env.header.version < crate::BALUARD_VERSION
            && let Ok(inner) = crate::vault::device_privkey::open_bytes(&unlocked.devkey_seal, &raw)
        {
            let _ = crate::vault::device_privkey::seal_file(
                &devkey_path,
                &inner,
                &unlocked.devkey_seal,
                Some(self.0.device_id),
            );
        }

        // 2. Local index cache (gitignored): invalidate if written under older version so it rebuilds as v4.
        let index_path = self.0.path.join("meta/index.enc");
        if let Ok(bytes) = std::fs::read(&index_path)
            && bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION)
        {
            let _ = std::fs::remove_file(&index_path);
            if let Ok(meta_entries) = std::fs::read_dir(self.0.path.join("meta")) {
                for entry in meta_entries.flatten() {
                    if entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with("index.enc.s")
                    {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }

        // Hold git-tracked v4 migration while classic-only devices remain enrolled.
        if self.0.write_envelope_version() < crate::BALUARD_VERSION {
            return Ok(0);
        }

        // 3. Git-tracked ciphers across ciphers/ and trash/ (flat + 1-level collection dirs).
        for root_dir in ["ciphers", "trash"] {
            let base = self.0.path.join(root_dir);
            if !base.is_dir() {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&base) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    if let Ok(sub_entries) = std::fs::read_dir(&p) {
                        for sub in sub_entries.flatten() {
                            if self.migrate_cipher_file_to_v4(unlocked, &sub.path()) {
                                git_migrated += 1;
                            }
                        }
                    }
                } else if self.migrate_cipher_file_to_v4(unlocked, &p) {
                    git_migrated += 1;
                }
            }
        }

        // 4. Git-tracked attachment blobs under entries/<cipher_id>/attachments/<att_id>.enc.
        let entries_dir = self.0.path.join("entries");
        if entries_dir.is_dir()
            && let Ok(cipher_dirs) = std::fs::read_dir(&entries_dir)
        {
            for cdir in cipher_dirs.flatten() {
                let cpath = cdir.path();
                let Some(cipher_id) = cpath
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|s| Uuid::parse_str(s).ok())
                else {
                    continue;
                };
                let att_dir = cpath.join("attachments");
                if !att_dir.is_dir() {
                    continue;
                }
                let Ok(att_entries) = std::fs::read_dir(&att_dir) else {
                    continue;
                };
                for att in att_entries.flatten() {
                    if self.migrate_attachment_file_to_v4(unlocked, cipher_id, &att.path()) {
                        git_migrated += 1;
                    }
                }
            }
        }

        // 5. Admin-only git-tracked metadata envelopes (team members cannot commit meta/**).
        if unlocked.holds_root() {
            if let Ok(root) = unlocked.root() {
                let rk_canary_path = self.0.path.join("meta/rk-canary.enc");
                if let Ok(bytes) = std::fs::read(&rk_canary_path)
                    && bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION)
                    && let Ok(env) = crate::vault::envelope::deserialize(&bytes)
                    && crate::vault::canary::verify_rk_canary(root, &bytes).is_ok()
                    && let Ok(new_bytes) = crate::vault::canary::create_rk_canary_with_version(
                        crate::BALUARD_VERSION,
                        root,
                        self.0.vault_id,
                        env.header.key_epoch,
                    )
                    && super::write_vault_file(&rk_canary_path, &new_bytes).is_ok()
                {
                    git_migrated += 1;
                }

                if let Ok(key) = hkdf_derive::derive_activity_key(root.as_bytes())
                    && Self::rewrap_meta_envelope_to_v4(
                        &self.0.path.join("meta/activity.enc"),
                        &key,
                    )
                {
                    git_migrated += 1;
                }
                if let Ok(key) = hkdf_derive::derive_generator_history_key(root.as_bytes())
                    && Self::rewrap_meta_envelope_to_v4(
                        &self.0.path.join("meta/generator-history.enc"),
                        &key,
                    )
                {
                    git_migrated += 1;
                }
            }

            let meta_ikm = unlocked.meta_ikm();
            if let Ok(key) = hkdf_derive::derive_settings_key(&meta_ikm)
                && Self::rewrap_meta_envelope_to_v4(&self.0.path.join("meta/settings.enc"), &key)
            {
                git_migrated += 1;
            }
            if let Ok(key) = hkdf_derive::derive_profile_key(&meta_ikm)
                && Self::rewrap_meta_envelope_to_v4(&self.0.path.join("meta/profile.enc"), &key)
            {
                git_migrated += 1;
            }
            if let Ok(key) = hkdf_derive::derive_folders_key(&meta_ikm) {
                if Self::rewrap_meta_envelope_to_v4(&self.0.path.join("meta/folders.enc"), &key) {
                    git_migrated += 1;
                }
                git_migrated +=
                    Self::rewrap_meta_dir_to_v4(&self.0.path.join("meta/folders"), &key);
            }
            if let Ok(key) = hkdf_derive::derive_tags_key(&meta_ikm) {
                if Self::rewrap_meta_envelope_to_v4(&self.0.path.join("meta/tags.enc"), &key) {
                    git_migrated += 1;
                }
                git_migrated += Self::rewrap_meta_dir_to_v4(&self.0.path.join("meta/tags"), &key);
            }
            let events_path = self.0.path.join("meta/share-events.enc");
            if let Ok(bytes) = std::fs::read(&events_path)
                && bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION)
                && let Ok(events) =
                    crate::vault::events::load(&self.0.path, self.0.vault_id, &meta_ikm)
                && crate::vault::events::save_with_version(
                    crate::BALUARD_VERSION,
                    &self.0.path,
                    self.0.vault_id,
                    &meta_ikm,
                    unlocked.current_epoch,
                    &events,
                )
                .is_ok()
            {
                git_migrated += 1;
            }

            // Stamp signed minimum client version floor once all devices are hybrid
            // and this admin device holds its Ed25519 signing key. Prefer the
            // session's cached signing key so unlocked hardware-key handles never
            // re-tap the security key when the floor already needs stamping.
            let min_ver_path = self
                .0
                .path
                .join(super::min_version::MIN_CLIENT_VERSION_FILE);
            let had_min_ver = min_ver_path.exists();
            let needs_min_ver_bump = if !had_min_ver {
                true
            } else {
                let target_ver =
                    semver::Version::parse(super::min_version::PQ_V4_MIN_CLIENT_VERSION).ok();
                std::fs::read_to_string(&min_ver_path)
                    .ok()
                    .and_then(|raw| {
                        serde_json::from_str::<super::min_version::MinClientVersionMarker>(&raw)
                            .ok()
                    })
                    .and_then(|m| semver::Version::parse(&m.min_client_version).ok())
                    .zip(target_ver)
                    .is_some_and(|(cur, tgt)| cur < tgt)
            };
            if needs_min_ver_bump
                && self
                    .0
                    .device_manager
                    .registry
                    .devices
                    .contains_key(&self.0.device_id)
            {
                let cached_sk = cached_device_signing_key(&self.0.path, self.0.device_id);
                let sk = match cached_sk {
                    Some(sk) => Some(sk),
                    None => load_device_privkeys(
                        &self.0.path,
                        self.0.device_id,
                        Some(&unlocked.devkey_seal),
                    )
                    .ok()
                    .map(|p| p.ed25519.clone()),
                };
                if let Some(sk) = sk
                    && super::min_version::stamp_min_version(
                        &self.0.path,
                        super::min_version::PQ_V4_MIN_CLIENT_VERSION,
                        self.0.device_id,
                        &sk,
                    )
                    .is_ok()
                    && !had_min_ver
                    && min_ver_path.exists()
                {
                    git_migrated += 1;
                }
            }
        }

        Ok(git_migrated)
    }

    fn migrate_cipher_file_to_v4(&self, unlocked: &UnlockedState, file_path: &Path) -> bool {
        let Some(cipher_id) = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.strip_suffix(".enc"))
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            return false;
        };
        let Ok(bytes) = std::fs::read(file_path) else {
            return false;
        };
        if !bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION) {
            return false;
        }
        let Ok(enc_env) = crate::vault::envelope::deserialize(&bytes) else {
            return false;
        };
        let Ok(item_key) = self.0.ciphers().resolve_item_key(
            unlocked,
            file_path,
            cipher_id,
            enc_env.header.key_epoch,
        ) else {
            return false;
        };
        let file = crate::vault::cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: bytes,
        };
        let Ok(raw_json) =
            crate::vault::cipher::decrypt_cipher_raw(self.0.vault_id, cipher_id, &file, &item_key)
        else {
            return false;
        };
        let Ok(new_file) = crate::vault::cipher::encrypt_cipher_raw_with_version(
            crate::BALUARD_VERSION,
            self.0.vault_id,
            cipher_id,
            &raw_json,
            &item_key,
            enc_env.header.key_epoch,
            enc_env.header.update_seq,
            enc_env.header.tier,
        ) else {
            return false;
        };
        super::write_vault_file(file_path, &new_file.envelope_bytes).is_ok()
    }

    fn migrate_attachment_file_to_v4(
        &self,
        unlocked: &UnlockedState,
        cipher_id: Uuid,
        att_path: &Path,
    ) -> bool {
        let Some(att_id) = att_path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.strip_suffix(".enc"))
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            return false;
        };
        let Ok(bytes) = std::fs::read(att_path) else {
            return false;
        };
        if !bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION) {
            return false;
        }
        let Ok(enc_env) = crate::vault::envelope::deserialize(&bytes) else {
            return false;
        };
        let Some(cipher_path) = self.find_cipher_file_path(cipher_id) else {
            return false;
        };
        let Ok(item_key) = self.0.ciphers().resolve_item_key(
            unlocked,
            &cipher_path,
            cipher_id,
            enc_env.header.key_epoch,
        ) else {
            return false;
        };
        let Ok(pt) = crate::vault::attachment::decrypt_attachment(
            self.0.vault_id,
            cipher_id,
            att_id,
            item_key.as_bytes(),
            &bytes,
        ) else {
            return false;
        };
        let Ok(new_bytes) = crate::vault::attachment::encrypt_attachment_with_version(
            crate::BALUARD_VERSION,
            self.0.vault_id,
            cipher_id,
            att_id,
            item_key.as_bytes(),
            &pt,
            enc_env.header.key_epoch,
            enc_env.header.update_seq,
        ) else {
            return false;
        };
        super::write_vault_file(att_path, &new_bytes).is_ok()
    }

    fn find_cipher_file_path(&self, cipher_id: Uuid) -> Option<std::path::PathBuf> {
        let filename = format!("{cipher_id}.enc");
        for root_dir in ["ciphers", "trash"] {
            let base = self.0.path.join(root_dir);
            let direct = base.join(&filename);
            if direct.is_file() {
                return Some(direct);
            }
            if let Ok(entries) = std::fs::read_dir(&base) {
                for entry in entries.flatten() {
                    let sub = entry.path().join(&filename);
                    if sub.is_file() {
                        return Some(sub);
                    }
                }
            }
        }
        None
    }

    fn rewrap_meta_envelope_to_v4(path: &Path, key: &[u8; 32]) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        if !bytes.first().is_some_and(|&v| v < crate::BALUARD_VERSION) {
            return false;
        }
        let Ok(env) = crate::vault::envelope::deserialize(&bytes) else {
            return false;
        };
        let Ok(pt) = crate::crypto::aead::decrypt(key, &env) else {
            return false;
        };
        let mut new_header = env.header.clone();
        new_header.version = crate::BALUARD_VERSION;
        let nonce = crate::crypto::aead::build_random_nonce();
        let Ok(new_env) = crate::crypto::aead::encrypt(key, &pt, &env.aad, &nonce, new_header)
        else {
            return false;
        };
        let Ok(new_bytes) = crate::vault::envelope::serialize(&new_env) else {
            return false;
        };
        super::write_vault_file(path, &new_bytes).is_ok()
    }

    fn rewrap_meta_dir_to_v4(dir: &Path, key: &[u8; 32]) -> usize {
        if !dir.is_dir() {
            return 0;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return 0;
        };
        let mut count = 0;
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "enc")
                && Self::rewrap_meta_envelope_to_v4(&p, key)
            {
                count += 1;
            }
        }
        count
    }

    /// Zeroize sensitive plaintext fields of a decrypted cipher in place.
    ///
    /// Shared by `rotate_root_key` and `revoke_device_and_rekey` so the
    /// per-kind zeroize logic cannot drift between them (B-5: rotate_root_key
    /// previously skipped this entirely, leaving every secret in the vault
    /// lingering in freed heap after a routine non-revocation rotation).
    ///
    /// Mirrors the field set in [`crate::sync::conflict::ConflictInfo::drop`].
    /// Notes, custom-field hidden values, and the kind-specific secret fields
    /// (Login password/TOTP/passkey keys, Card number/code, SshKey private
    /// Re-wrap the Root Key in meta/recovery.json after rotation.
    /// Reads the stored recovery X25519 public key and HPKE-wraps the new Root Key.
    /// If recovery.json doesn't exist or lacks the pubkey field, silently skips.
    fn rewrap_recovery_key(vault_path: &Path, new_root_key: &RootKey) -> Result<(), BaluardError> {
        let recovery_path = vault_path.join("meta/recovery.json");
        if !recovery_path.exists() {
            return Ok(());
        }

        let data = std::fs::read_to_string(&recovery_path)
            .map_err(|e| VaultError::Metadata(format!("read recovery.json: {e}")))?;
        let mut json: serde_json::Value = serde_json::from_str(&data)
            .map_err(|e| VaultError::Corrupt(format!("parse recovery.json: {e}")))?;

        let pubkey_hex = match json["recovery_x25519_pubkey"].as_str() {
            Some(h) => h,
            None => {
                // Legacy vault without pubkey field — cannot re-wrap.
                // Recovery phrase will unwrap the OLD Root Key, which is stale after rotation.
                // Log loudly; user should re-create vault or re-enroll via recovery phrase.
                eprintln!(
                    "WARNING: recovery.json lacks recovery_x25519_pubkey; recovery re-wrap skipped. \
                     Recovery phrase will NOT work after this rotation. \
                     Re-enroll via recovery phrase to fix."
                );
                return Ok(());
            }
        };

        let pubkey_bytes: [u8; 32] = hex::decode(pubkey_hex)
            .map_err(|e| VaultError::Corrupt(format!("recovery pubkey hex: {e}")))?
            .try_into()
            .map_err(|_| VaultError::Corrupt("recovery pubkey wrong length".into()))?;
        let hybrid_pub =
            match json["recovery_hybrid_pubkey"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(h) => Some(super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(
                    || VaultError::Corrupt("recovery hybrid pubkey wrong length".into()),
                )?),
                None => None,
            };

        let pubkey = x25519_dalek::PublicKey::from(pubkey_bytes);
        let wrapped = crate::crypto::hpke_wrap::wrap_for_recipient(
            new_root_key.as_bytes(),
            &pubkey,
            hybrid_pub.as_deref(),
            "recovery-keywrap",
        )?;

        // Update the JSON in-place
        json["ephemeral_public"] =
            serde_json::Value::String(hex::encode(&wrapped.ephemeral_public));
        json["encrypted_key"] = serde_json::Value::String(hex::encode(&wrapped.encrypted_key));
        json["tag"] = serde_json::Value::String(hex::encode(wrapped.tag));
        if let Some(s) = wrapped.suite_name() {
            json["suite"] = serde_json::Value::String(s.to_string());
        } else if let Some(obj) = json.as_object_mut() {
            obj.remove("suite");
        }

        let tmp = recovery_path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&json).unwrap())?;
        // H4 fix: enforce 0600 on file holding HPKE-wrapped Root Key
        let _ = set_owner_only(&tmp);
        std::fs::rename(&tmp, &recovery_path)?;

        Ok(())
    }

    /// Check if there is a pending rotation that needs processing.
    pub fn has_pending_rotation(&self) -> bool {
        self.0.device_manager.epoch_state() == crate::keys::epoch::EpochState::Rotating
    }

    /// Get the current epoch state from DeviceManager.
    pub fn epoch_state(&self) -> crate::keys::epoch::EpochState {
        self.0.device_manager.epoch_state()
    }
}

/// Zeroize decrypted secret fields on a cipher in place after re-encryption.
pub(crate) fn zeroize_decrypted_cipher(existing: &mut crate::types::Cipher) {
    use zeroize::Zeroize;
    if let Some(n) = existing.notes.as_mut() {
        n.zeroize();
    }
    for cf in existing.custom_fields.iter_mut() {
        if matches!(cf.field_type, crate::types::CustomFieldType::Hidden) {
            cf.value.zeroize();
        }
    }
    match &mut existing.kind {
        crate::types::CipherKind::Login(d) => {
            if let Some(p) = d.password.as_mut() {
                p.zeroize();
            }
            if let Some(u) = d.username.as_mut() {
                u.zeroize();
            }
            if let Some(t) = d.totp_uri.as_mut() {
                t.zeroize();
            }
            if let Some(ref mut fido2_list) = d.fido2_credentials {
                for pk in fido2_list.iter_mut() {
                    if let Some(k) = pk.private_key.as_mut() {
                        k.zeroize();
                    }
                    if let Some(k) = pk.prf_key.as_mut() {
                        k.zeroize();
                    }
                    // BW imports keep the PKCS#8 private key in key_value.
                    pk.key_value.zeroize();
                }
            }
        }
        crate::types::CipherKind::Card(d) => {
            if let Some(n) = d.number.as_mut() {
                n.zeroize();
            }
            if let Some(c) = d.code.as_mut() {
                c.zeroize();
            }
        }
        crate::types::CipherKind::SshKey(d) => {
            if let Some(k) = d.private_key.as_mut() {
                k.zeroize();
            }
        }
        crate::types::CipherKind::SigningKey(d) => {
            if let Some(k) = d.private_key.as_mut() {
                k.zeroize();
            }
            if let Some(k) = d.passphrase.as_mut() {
                k.zeroize();
            }
        }
        crate::types::CipherKind::Identity(d) => {
            for secret in [
                d.username.as_mut(),
                d.email.as_mut(),
                d.passport_number.as_mut(),
                d.license_number.as_mut(),
                d.ssn.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                secret.zeroize();
            }
        }
        crate::types::CipherKind::BankAccount(d) => {
            for secret in [
                d.account_number.as_mut(),
                d.routing_number.as_mut(),
                d.branch_number.as_mut(),
                d.pin.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                secret.zeroize();
            }
        }
        crate::types::CipherKind::DriversLicense(d) => {
            for secret in [d.license_number.as_mut(), d.date_of_birth.as_mut()]
                .into_iter()
                .flatten()
            {
                secret.zeroize();
            }
        }
        crate::types::CipherKind::Passport(d) => {
            for secret in [d.passport_number.as_mut(), d.date_of_birth.as_mut()]
                .into_iter()
                .flatten()
            {
                secret.zeroize();
            }
        }
        crate::types::CipherKind::SecureNote => {}
    }
    // URIs and history carry account identifiers too.
    if let crate::types::CipherKind::Login(d) = &mut existing.kind {
        for uri in d.uris.iter_mut() {
            uri.uri.zeroize();
        }
    }
    for entry in existing.password_history.iter_mut() {
        entry.password.zeroize();
    }
}
