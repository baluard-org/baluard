//! Vault-wide signed minimum client version marker (ADR 0117 Wave PQ-0).
//!
//! `meta/min-client-version.json` carries an admin-signed semver floor so older
//! binaries fail cleanly with [`VaultError::VaultMinClientTooNew`] at unlock
//! and sync before hitting post-quantum format or KEM-length failures.

use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::crypto::signature;
use crate::devices::DeviceRegistry;
use crate::error::{BaluardError, VaultError};
use crate::vault::members::{MEMBERS_DIR, MemberRole, member_role_for_device};

/// Relative path of the git-tracked minimum client version marker.
pub const MIN_CLIENT_VERSION_FILE: &str = "meta/min-client-version.json";

/// Minimum client version stamped for PQ-1 (vault format v4).
pub const PQ_V4_MIN_CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Current schema version for [`MinClientVersionMarker`].
pub const MIN_CLIENT_VERSION_FORMAT: u32 = 1;

const MAX_MARKER_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MinClientVersionMarker {
    pub version: u32,
    pub min_client_version: String,
    pub signer_device_id: Uuid,
    pub updated_at: u64,
    pub signature: String,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl MinClientVersionMarker {
    fn signing_payload(
        version: u32,
        min_client_version: &str,
        signer_device_id: Uuid,
        updated_at: u64,
    ) -> Vec<u8> {
        format!(
            "baluard-min-client-version-v1\n{version}\n{min_client_version}\n{signer_device_id}\n{updated_at}"
        )
        .into_bytes()
    }

    /// Create and sign a marker with an admin device's Ed25519 signing key.
    pub fn sign(
        min_client_version: &str,
        signer_device_id: Uuid,
        signing_key: &SigningKey,
    ) -> Result<Self, BaluardError> {
        semver::Version::parse(min_client_version).map_err(|e| {
            VaultError::InvalidOperation(format!("invalid min_client_version semver: {e}"))
        })?;
        let updated_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let payload = Self::signing_payload(
            MIN_CLIENT_VERSION_FORMAT,
            min_client_version,
            signer_device_id,
            updated_at,
        );
        let sig = signature::sign(signing_key, &payload)?;
        Ok(Self {
            version: MIN_CLIENT_VERSION_FORMAT,
            min_client_version: min_client_version.to_string(),
            signer_device_id,
            updated_at,
            signature: hex::encode(sig.to_bytes()),
            extra: serde_json::Map::new(),
        })
    }

    /// Write this marker atomically into `meta/min-client-version.json`.
    pub fn write_to_vault(&self, vault_path: &Path) -> Result<(), BaluardError> {
        let json = serde_json::to_string_pretty(self).map_err(|e| {
            VaultError::Metadata(format!("serialize min_client_version marker: {e}"))
        })?;
        super::write_vault_file(&vault_path.join(MIN_CLIENT_VERSION_FILE), json.as_bytes()).map_err(
            |e| {
                BaluardError::from(VaultError::Metadata(format!(
                    "write min_client_version marker: {e}"
                )))
            },
        )
    }

    /// Verify signature, admin authority (when `is_admin` is supplied), and
    /// check `min_client_version <= current_version`.
    pub fn verify_and_check(
        &self,
        roster: &HashMap<Uuid, [u8; 32]>,
        is_admin: Option<&dyn Fn(Uuid) -> bool>,
        current_version: &str,
    ) -> Result<(), BaluardError> {
        if self.version == 0 {
            return Err(VaultError::Corrupt("min-client-version format version 0".into()).into());
        }
        if self.version > MIN_CLIENT_VERSION_FORMAT {
            return Err(VaultError::VaultMinClientTooNew {
                required: self.min_client_version.clone(),
                current: current_version.to_string(),
            }
            .into());
        }

        let required_ver = semver::Version::parse(&self.min_client_version)
            .map_err(|e| VaultError::Corrupt(format!("invalid min_client_version: {e}")))?;
        let current_ver = semver::Version::parse(current_version).map_err(|e| {
            VaultError::Metadata(format!(
                "invalid current client version {current_version}: {e}"
            ))
        })?;

        let vk_bytes = roster.get(&self.signer_device_id).ok_or_else(|| {
            VaultError::Corrupt(format!(
                "min-client-version signer {} is not an enrolled device",
                self.signer_device_id
            ))
        })?;
        if let Some(check_admin) = is_admin
            && !check_admin(self.signer_device_id)
        {
            return Err(VaultError::Corrupt(format!(
                "min-client-version signer {} is not an admin",
                self.signer_device_id
            ))
            .into());
        }

        let vk = signature::verifying_key_from_bytes(vk_bytes)
            .map_err(|_| VaultError::Corrupt("min-client-version signer key invalid".into()))?;
        let sig_bytes = hex::decode(&self.signature)
            .map_err(|_| VaultError::Corrupt("min-client-version signature hex".into()))?;
        let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
            .map_err(|_| VaultError::Corrupt("min-client-version signature length".into()))?;
        let payload = Self::signing_payload(
            self.version,
            &self.min_client_version,
            self.signer_device_id,
            self.updated_at,
        );
        signature::verify(&vk, &payload, &sig)
            .map_err(|_| VaultError::Corrupt("min-client-version signature invalid".into()))?;

        if required_ver > current_ver {
            return Err(VaultError::VaultMinClientTooNew {
                required: self.min_client_version.clone(),
                current: current_version.to_string(),
            }
            .into());
        }
        Ok(())
    }
}

/// Parse a `DeviceRegistry` into a `{device_id -> ed25519_verifying_key}` map.
pub fn roster_keys_from_registry(reg: &DeviceRegistry) -> HashMap<Uuid, [u8; 32]> {
    let mut out = HashMap::with_capacity(reg.devices.len());
    for (id, entry) in &reg.devices {
        if let Ok(bytes) = hex::decode(&entry.signing_public_key)
            && let Ok(arr) = <[u8; 32]>::try_from(bytes)
        {
            out.insert(*id, arr);
        }
    }
    out
}

/// Check the vault's `meta/min-client-version.json` on disk against this build's version.
pub fn check_vault(vault_path: &Path) -> Result<(), BaluardError> {
    check_vault_for_version(vault_path, env!("CARGO_PKG_VERSION"))
}

/// Sign and write `meta/min-client-version.json` monotonically (never lowers
/// an already-higher valid marker on disk).
pub fn stamp_min_version(
    vault_path: &Path,
    min_client_version: &str,
    signer_device_id: Uuid,
    signing_key: &SigningKey,
) -> Result<(), BaluardError> {
    let target = semver::Version::parse(min_client_version).map_err(|e| {
        VaultError::InvalidOperation(format!("invalid min_client_version semver: {e}"))
    })?;
    let marker_path = vault_path.join(MIN_CLIENT_VERSION_FILE);
    if marker_path.exists()
        && let Ok(raw) = std::fs::read_to_string(&marker_path)
        && let Ok(existing) = serde_json::from_str::<MinClientVersionMarker>(&raw)
        && let Ok(existing_ver) = semver::Version::parse(&existing.min_client_version)
        && existing_ver >= target
    {
        return Ok(());
    }
    let marker = MinClientVersionMarker::sign(min_client_version, signer_device_id, signing_key)?;
    marker.write_to_vault(vault_path)
}

/// Re-sign `meta/min-client-version.json` when the current signer device's key
/// rotates or is revoked, preserving its existing `min_client_version` floor.
pub fn resign_if_signed_by(
    vault_path: &Path,
    previous_signer_device_id: Uuid,
    new_signer_device_id: Uuid,
    signing_key: &SigningKey,
) -> Result<(), BaluardError> {
    let marker_path = vault_path.join(MIN_CLIENT_VERSION_FILE);
    if !marker_path.exists() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(&marker_path)
        .map_err(|e| VaultError::Metadata(format!("read min_client_version marker: {e}")))?;
    let existing: MinClientVersionMarker = serde_json::from_str(&raw)
        .map_err(|e| VaultError::Corrupt(format!("parse min-client-version marker: {e}")))?;
    if existing.signer_device_id != previous_signer_device_id {
        return Ok(());
    }
    let marker = MinClientVersionMarker::sign(
        &existing.min_client_version,
        new_signer_device_id,
        signing_key,
    )?;
    marker.write_to_vault(vault_path)
}

/// Re-sign `meta/min-client-version.json` when the current signer device is no
/// longer a live admin (e.g., removed, demoted, or tombstoned during recovery).
pub fn resign_if_signer_not_live_admin(
    vault_path: &Path,
    new_signer_device_id: Uuid,
    signing_key: &SigningKey,
) -> Result<(), BaluardError> {
    let marker_path = vault_path.join(MIN_CLIENT_VERSION_FILE);
    if !marker_path.exists() {
        return Ok(());
    }
    let raw = std::fs::read_to_string(&marker_path)
        .map_err(|e| VaultError::Metadata(format!("read min_client_version marker: {e}")))?;
    let existing: MinClientVersionMarker = serde_json::from_str(&raw)
        .map_err(|e| VaultError::Corrupt(format!("parse min-client-version marker: {e}")))?;
    let reg_raw = std::fs::read_to_string(vault_path.join("meta/devices.json"))
        .map_err(|e| VaultError::Corrupt(format!("read devices.json for version check: {e}")))?;
    let reg: DeviceRegistry = serde_json::from_str(&reg_raw)
        .map_err(|e| VaultError::Corrupt(format!("parse devices.json for version check: {e}")))?;
    let in_roster = roster_keys_from_registry(&reg).contains_key(&existing.signer_device_id);
    let strict_members = vault_path.join(MEMBERS_DIR).exists();
    let is_live_admin = if strict_members {
        matches!(
            member_role_for_device(vault_path, existing.signer_device_id),
            Some(MemberRole::Owner | MemberRole::Admin)
        )
    } else {
        true
    };
    if in_roster && is_live_admin {
        return Ok(());
    }
    let marker = MinClientVersionMarker::sign(
        &existing.min_client_version,
        new_signer_device_id,
        signing_key,
    )?;
    marker.write_to_vault(vault_path)
}

/// Check the vault's `meta/min-client-version.json` on disk against `current_version`.
pub fn check_vault_for_version(
    vault_path: &Path,
    current_version: &str,
) -> Result<(), BaluardError> {
    // Anti-rollback floor: the highest signed requirement this install
    // has enforced locally outlives the marker file, so deleting or
    // rewinding the marker must not lower the bar (review F4).
    if let Ok(ratchet) = crate::vault::pq_ratchet::PqRatchetState::load_or_default(vault_path)
        && let Some(floor) = ratchet.min_client_floor.as_deref()
        && let (Ok(f), Ok(c)) = (
            semver::Version::parse(floor),
            semver::Version::parse(current_version),
        )
        && f > c
    {
        return Err(VaultError::VaultMinClientTooNew {
            required: floor.to_string(),
            current: current_version.to_string(),
        }
        .into());
    }

    let marker_path = vault_path.join(MIN_CLIENT_VERSION_FILE);
    let meta = match std::fs::symlink_metadata(&marker_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(
                VaultError::Metadata(format!("stat min-client-version marker: {e}")).into(),
            );
        }
    };
    if !meta.is_file() {
        return Err(
            VaultError::Corrupt("min-client-version marker is not a regular file".into()).into(),
        );
    }
    if meta.len() > MAX_MARKER_BYTES {
        return Err(VaultError::Corrupt("min-client-version marker oversized".into()).into());
    }

    let mut raw = String::new();
    std::fs::File::open(&marker_path)
        .map_err(|e| VaultError::Metadata(format!("read min-client-version marker: {e}")))?
        .take(MAX_MARKER_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| VaultError::Corrupt(format!("read min-client-version marker: {e}")))?;
    if raw.len() as u64 > MAX_MARKER_BYTES {
        return Err(VaultError::Corrupt("min-client-version marker oversized".into()).into());
    }

    let marker: MinClientVersionMarker = serde_json::from_str(&raw)
        .map_err(|e| VaultError::Corrupt(format!("parse min-client-version marker: {e}")))?;

    let reg_raw = std::fs::read_to_string(vault_path.join("meta/devices.json"))
        .map_err(|e| VaultError::Corrupt(format!("read devices.json for version check: {e}")))?;
    let reg: DeviceRegistry = serde_json::from_str(&reg_raw)
        .map_err(|e| VaultError::Corrupt(format!("parse devices.json for version check: {e}")))?;
    let roster = roster_keys_from_registry(&reg);

    let strict_members = vault_path.join(MEMBERS_DIR).exists();
    let admin_check = |dev_id: Uuid| {
        matches!(
            member_role_for_device(vault_path, dev_id),
            Some(MemberRole::Owner | MemberRole::Admin)
        )
    };
    marker.verify_and_check(
        &roster,
        strict_members.then_some(&admin_check as &dyn Fn(Uuid) -> bool),
        current_version,
    )?;
    record_min_client_floor(vault_path, &marker.min_client_version);
    Ok(())
}

/// Persist the accepted requirement as the local floor when it is higher
/// than anything seen before. Best-effort save: a ratchet write failure
/// must not fail a check that already passed.
fn record_min_client_floor(vault_path: &Path, required: &str) {
    let Ok(mut ratchet) = crate::vault::pq_ratchet::PqRatchetState::load_or_default(vault_path)
    else {
        return;
    };
    let higher = match ratchet.min_client_floor.as_deref() {
        None => true,
        Some(f) => matches!(
            (semver::Version::parse(required), semver::Version::parse(f)),
            (Ok(a), Ok(b)) if a > b
        ),
    };
    if higher {
        ratchet.min_client_floor = Some(required.to_string());
        let _ = ratchet.save(vault_path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_vault_with_admin() -> (tempfile::TempDir, Uuid, SigningKey) {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("meta")).unwrap();
        let (sk, vk) = signature::generate_ed25519_keypair();
        let dev_id = Uuid::new_v4();
        let mut reg = DeviceRegistry::new();
        reg.enroll_with_id(
            dev_id,
            "Admin".into(),
            [1u8; 32],
            signature::verifying_key_bytes(&vk),
            None,
        )
        .unwrap();
        std::fs::write(
            dir.path().join("meta/devices.json"),
            reg.to_deterministic_json().unwrap(),
        )
        .unwrap();
        (dir, dev_id, sk)
    }

    #[test]
    fn absent_marker_passes() {
        let dir = tempfile::tempdir().unwrap();
        check_vault_for_version(dir.path(), "0.13.3").unwrap();
    }

    #[test]
    fn signed_marker_allows_equal_or_newer_and_refuses_older() {
        let (dir, dev_id, sk) = setup_vault_with_admin();
        let marker = MinClientVersionMarker::sign("0.14.0", dev_id, &sk).unwrap();
        marker.write_to_vault(dir.path()).unwrap();

        check_vault_for_version(dir.path(), "0.14.0").unwrap();
        check_vault_for_version(dir.path(), "4.0.0").unwrap();

        let err = check_vault_for_version(dir.path(), "0.13.3").unwrap_err();
        assert!(matches!(
            err,
            BaluardError::Vault(VaultError::VaultMinClientTooNew { .. })
        ));
        assert!(err.to_string().contains("update Baluard"));
    }

    #[test]
    fn forged_or_tampered_marker_fails_closed() {
        let (dir, dev_id, sk) = setup_vault_with_admin();
        let mut marker = MinClientVersionMarker::sign("0.13.3", dev_id, &sk).unwrap();
        marker.min_client_version = "0.14.0".into();
        marker.write_to_vault(dir.path()).unwrap();

        let err = check_vault_for_version(dir.path(), "0.13.3").unwrap_err();
        assert!(matches!(err, BaluardError::Vault(VaultError::Corrupt(_))));

        let (rogue_sk, _) = signature::generate_ed25519_keypair();
        let rogue = MinClientVersionMarker::sign("0.14.0", Uuid::new_v4(), &rogue_sk).unwrap();
        rogue.write_to_vault(dir.path()).unwrap();
        assert!(check_vault_for_version(dir.path(), "0.13.3").is_err());
    }

    #[test]
    fn non_admin_signer_rejected_on_strict_vault() {
        let (dir, admin_id, _) = setup_vault_with_admin();
        let (ed_sk, ed_vk) = signature::generate_ed25519_keypair();
        let editor_dev = Uuid::new_v4();
        let mut reg: DeviceRegistry = serde_json::from_str(
            &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
        )
        .unwrap();
        reg.enroll_with_id(
            editor_dev,
            "Editor".into(),
            [2u8; 32],
            signature::verifying_key_bytes(&ed_vk),
            Some(admin_id),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("meta/devices.json"),
            reg.to_deterministic_json().unwrap(),
        )
        .unwrap();

        let editor_member = Uuid::new_v4();
        crate::vault::members::write_member(
            dir.path(),
            &crate::vault::members::MemberFile {
                id: editor_member,
                display_name: "Editor".into(),
                email: None,
                role: MemberRole::Editor,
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
            dir.path(),
            &crate::vault::members::DeviceBinding {
                device_id: editor_dev,
                member_id: editor_member,
                extra: Default::default(),
            },
        )
        .unwrap();

        let marker = MinClientVersionMarker::sign("0.14.0", editor_dev, &ed_sk).unwrap();
        marker.write_to_vault(dir.path()).unwrap();
        let err = check_vault_for_version(dir.path(), "0.14.0").unwrap_err();
        assert!(err.to_string().contains("not an admin"));
    }
}
