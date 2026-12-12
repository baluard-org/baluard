//! Local sticky post-quantum ratchet storage (ADR 0117 Wave PQ-0).
//!
//! Tracks whether a vault has observed hybrid wrapping and which devices or
//! members have published hybrid keys, plus the PQ signing generation floor.
//! Stored locally in gitignored `meta/pq-ratchet.json`. Inert in v3.x; enforced
//! starting in v4 (Wave PQ-1 / PQ-2) so a remote writer cannot strip a hybrid
//! public key and force a classical downgrade.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{BaluardError, VaultError};

/// Local-only (gitignored) sticky PQ ratchet state path relative to vault root.
pub const PQ_RATCHET_FILE: &str = "meta/pq-ratchet.json";

/// Schema version for [`PqRatchetState`].
pub const PQ_RATCHET_FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqRatchetState {
    #[serde(default = "default_ratchet_version")]
    pub version: u32,
    /// Sticky vault-wide flag: once hybrid wraps are observed, never reverts.
    #[serde(default)]
    pub has_hybrid: bool,
    /// Devices that have published a hybrid encryption key in a signed roster record.
    #[serde(default)]
    pub hybrid_devices: BTreeSet<Uuid>,
    /// Members that have published a hybrid wrap key in a signed member record.
    #[serde(default)]
    pub hybrid_members: BTreeSet<Uuid>,
    /// Sticky floor for PQ signing generations (inert until Wave PQ-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_pq_sig_generation: Option<u64>,
    /// Highest signed min-client requirement this install has enforced
    /// on this vault. Outlives the marker file: deleting or rewinding
    /// `meta/min-client-version.json` must never lower the bar.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_client_floor: Option<String>,
    /// Unix timestamp when mixed-fleet grace tracking started (first hybrid key observed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hybrid_started_at: Option<u64>,
    /// Unix timestamp when a PQ signing key was first observed in a roster
    /// (PQ-2). Starts the 90-day Ed25519-only grace window after which
    /// PQ-published devices must sign dual.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_sig_started_at: Option<u64>,
    /// Key-identity pins for ratcheted devices (BL0016, review fix:
    /// renamed from key_pins; the old HashMap shape degrades into the
    /// extra map on files written by intermediate builds). The first
    /// sighting of a ratcheted device's key halves pins them. The only
    /// sanctioned in-place key change is the hardware-seal rotation
    /// (rotate_and_seal), which swaps BOTH halves under the same device
    /// id and commits with the old signing key — that shape re-pins. A
    /// hybrid-only change with the signing key unchanged has no
    /// sanctioned writer and is tampering.
    #[serde(default)]
    pub device_key_pins: std::collections::BTreeMap<Uuid, DeviceKeyPinEntry>,
    /// Forward-compat preservation of future ratchet fields.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Pinned key-half identities of one ratcheted device (sha256 hex).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeviceKeyPinEntry {
    pub hybrid_sha256: String,
    pub signing_sha256: String,
}

/// Outcome of checking a ratcheted device's key halves against its pin.
pub enum DeviceKeyPin {
    /// No pin existed; the key is now pinned (caller must persist).
    Pinned,
    /// The key matches the pin.
    Matched,
    /// Both key halves changed: the hardware-seal rotation shape,
    /// sanctioned because the commit rides the old signing key.
    RePinned,
    /// The hybrid key changed while the signing key stayed put: no
    /// sanctioned writer does that; tampering under a pinned id.
    Mismatched,
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn default_ratchet_version() -> u32 {
    PQ_RATCHET_FORMAT
}

impl Default for PqRatchetState {
    fn default() -> Self {
        Self {
            min_client_floor: None,
            version: PQ_RATCHET_FORMAT,
            has_hybrid: false,
            hybrid_devices: BTreeSet::new(),
            hybrid_members: BTreeSet::new(),
            min_pq_sig_generation: None,
            hybrid_started_at: None,
            device_key_pins: Default::default(),
            pq_sig_started_at: None,
            extra: serde_json::Map::new(),
        }
    }
}

impl PqRatchetState {
    /// Load local ratchet state, returning a fresh default when absent.
    pub fn load_or_default(vault_path: &Path) -> Result<Self, BaluardError> {
        let path = vault_path.join(PQ_RATCHET_FILE);
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(VaultError::Metadata(format!("read pq-ratchet: {e}")).into());
            }
        };
        serde_json::from_str(&raw)
            .map_err(|e| VaultError::Corrupt(format!("parse pq-ratchet: {e}")).into())
    }

    /// Persist ratchet state atomically with 0600 permissions.
    pub fn save(&self, vault_path: &Path) -> Result<(), BaluardError> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| VaultError::Metadata(format!("serialize pq-ratchet: {e}")))?;
        super::write_vault_file(&vault_path.join(PQ_RATCHET_FILE), json.as_bytes())
            .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write pq-ratchet: {e}"))))
    }

    /// Ratchet `has_hybrid` to true. Returns true if state changed.
    /// Sticky PQ-2 observation: record the first time a PQ signing key was
    /// seen in a roster. Never rewinds.
    pub fn observe_pq_signing(&mut self, now: u64) -> bool {
        if self.pq_sig_started_at.is_none() {
            self.pq_sig_started_at = Some(now);
            return true;
        }
        false
    }

    pub fn mark_has_hybrid(&mut self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.mark_has_hybrid_at(now)
    }

    /// Ratchet `has_hybrid` to true and latch `hybrid_started_at` once.
    pub fn mark_has_hybrid_at(&mut self, now_secs: u64) -> bool {
        let mut changed = false;
        if !self.has_hybrid {
            self.has_hybrid = true;
            changed = true;
        }
        if self.hybrid_started_at.is_none() {
            self.hybrid_started_at = Some(now_secs);
            changed = true;
        }
        changed
    }

    /// Record a device as hybrid-capable (monotonic). Returns true if newly added.
    pub fn record_hybrid_device(&mut self, device_id: Uuid) -> bool {
        self.hybrid_devices.insert(device_id)
    }

    /// Record a member as hybrid-capable (monotonic). Returns true if newly added.
    pub fn record_hybrid_member(&mut self, member_id: Uuid) -> bool {
        self.hybrid_members.insert(member_id)
    }

    /// Raise the sticky PQ signing generation floor (never lowers).
    pub fn advance_pq_sig_generation(&mut self, generation: u64) -> bool {
        match self.min_pq_sig_generation {
            Some(prev) if prev >= generation => false,
            _ => {
                self.min_pq_sig_generation = Some(generation);
                true
            }
        }
    }

    pub fn is_device_ratcheted(&self, device_id: &Uuid) -> bool {
        self.hybrid_devices.contains(device_id)
    }

    /// Check a ratcheted device's key halves against its pin. First
    /// sighting pins silently, so vaults upgraded after keys were
    /// already in history do not refuse their own rosters. A hybrid
    /// change whose signing half also changed matches the rotation
    /// shape and re-pins; a hybrid-only change is tampering.
    pub fn check_device_pins(
        &mut self,
        device_id: &Uuid,
        hybrid_pub: &[u8],
        signing_pub_hex: &str,
    ) -> DeviceKeyPin {
        match self.device_key_pins.get(device_id) {
            None => {
                self.device_key_pins.insert(
                    *device_id,
                    DeviceKeyPinEntry {
                        hybrid_sha256: sha256_hex(hybrid_pub),
                        signing_sha256: sha256_hex(signing_pub_hex.as_bytes()),
                    },
                );
                DeviceKeyPin::Pinned
            }
            Some(pin) if pin.hybrid_sha256 == sha256_hex(hybrid_pub) => DeviceKeyPin::Matched,
            Some(pin) if pin.signing_sha256 != sha256_hex(signing_pub_hex.as_bytes()) => {
                self.device_key_pins.insert(
                    *device_id,
                    DeviceKeyPinEntry {
                        hybrid_sha256: sha256_hex(hybrid_pub),
                        signing_sha256: sha256_hex(signing_pub_hex.as_bytes()),
                    },
                );
                DeviceKeyPin::RePinned
            }
            Some(_) => DeviceKeyPin::Mismatched,
        }
    }

    pub fn is_member_ratcheted(&self, member_id: &Uuid) -> bool {
        self.hybrid_members.contains(member_id)
    }

    /// Verify that a device known to be hybrid-capable has not been stripped
    /// back to classical-only by a hostile or stale writer.
    pub fn ensure_device_not_downgraded(
        &self,
        device_id: &Uuid,
        hybrid_pub: Option<&[u8]>,
    ) -> Result<(), BaluardError> {
        if self.is_device_ratcheted(device_id) && hybrid_pub.is_none() {
            return Err(crate::error::CryptoError::HybridDowngradeRefused.into());
        }
        Ok(())
    }

    /// Verify that a member known to be hybrid-capable has not been stripped
    /// back to classical-only by a hostile or stale writer.
    pub fn ensure_member_not_downgraded(
        &self,
        member_id: &Uuid,
        hybrid_pub: Option<&[u8]>,
    ) -> Result<(), BaluardError> {
        if self.is_member_ratcheted(member_id) && hybrid_pub.is_none() {
            return Err(crate::error::CryptoError::HybridDowngradeRefused.into());
        }
        Ok(())
    }
}

/// Decode and validate a hex-encoded X25519MLKEM768 public key (1216 bytes).
pub fn decode_hybrid_pubkey_hex(hex_str: &str) -> Option<Vec<u8>> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    (bytes.len() == crate::crypto::hpke_wrap::HYBRID_PUBLIC_KEY_LEN).then_some(bytes)
}

/// Decode a hex-encoded ML-DSA-65 verifying key (1952 bytes).
pub fn decode_pq_signing_pubkey_hex(hex_str: &str) -> Option<Vec<u8>> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    (bytes.len() == crate::crypto::pq_sig::MLDSA65_VK_LEN).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ratchet_roundtrip_is_monotonic_and_preserves_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = PqRatchetState::load_or_default(dir.path()).unwrap();
        assert!(!state.has_hybrid);
        assert!(state.hybrid_devices.is_empty());

        let d1 = Uuid::new_v4();
        let m1 = Uuid::new_v4();
        assert!(state.mark_has_hybrid());
        assert!(!state.mark_has_hybrid());
        assert!(state.record_hybrid_device(d1));
        assert!(!state.record_hybrid_device(d1));
        assert!(state.record_hybrid_member(m1));
        assert!(state.advance_pq_sig_generation(3));
        assert!(!state.advance_pq_sig_generation(2));
        assert!(!state.advance_pq_sig_generation(3));
        state
            .extra
            .insert("future_flag".into(), serde_json::json!("v5"));
        state.save(dir.path()).unwrap();

        let reloaded = PqRatchetState::load_or_default(dir.path()).unwrap();
        assert!(reloaded.has_hybrid);
        assert!(reloaded.is_device_ratcheted(&d1));
        assert!(reloaded.is_member_ratcheted(&m1));
        assert_eq!(reloaded.min_pq_sig_generation, Some(3));
        assert_eq!(
            reloaded.extra.get("future_flag"),
            Some(&serde_json::json!("v5"))
        );
    }
}
