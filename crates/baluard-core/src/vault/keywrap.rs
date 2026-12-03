//! Keywrap file parsing and writing helpers.
//!
//! Shared between vault handle (unlock, rotation), device manager, extract, and creation.

use std::path::Path;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::hpke_wrap;
use crate::error::{BaluardError, VaultError};
use crate::keys::hierarchy::RootKey;
use crate::recovery::RecoveryPhrase;

/// Parsed keywrap data: HPKE ephemeral public key, ciphertext, auth tag, and suite.
#[derive(Debug)]
pub struct KeywrapData {
    pub ephemeral_public: Vec<u8>,
    pub encrypted_key: Vec<u8>,
    pub tag: [u8; 16],
    pub suite: Option<hpke_wrap::HpkeSuite>,
}

/// Parse a keywrap JSON file into structured data.
///
/// Expected format:
/// ```json
/// {
///   "ephemeral_public": "<hex>",
///   "encrypted_key": "<hex>",
///   "tag": "<hex>",
///   "suite": "HybridX25519MlKem768" // optional; omitted for legacy classic
/// }
/// ```
pub fn parse_keywrap_json(json_str: &str) -> Result<KeywrapData, BaluardError> {
    let keywrap: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| VaultError::Corrupt(format!("keywrap json: {e}")))?;

    let suite = hpke_wrap::validate_suite_json_value(keywrap.get("suite"))?;
    let expected_eph_len = match suite {
        Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768) => hpke_wrap::HYBRID_ENCAPPED_LEN,
        None | Some(hpke_wrap::HpkeSuite::ClassicX25519) => 32,
    };

    let eph_pub = hex::decode(keywrap["ephemeral_public"].as_str().unwrap_or(""))
        .map_err(|e| VaultError::Corrupt(format!("ephemeral_public hex: {e}")))?;
    if eph_pub.len() != expected_eph_len {
        return Err(VaultError::Corrupt(format!(
            "ephemeral_public: expected {expected_eph_len} bytes, got {}",
            eph_pub.len()
        ))
        .into());
    }

    let ct = hex::decode(keywrap["encrypted_key"].as_str().unwrap_or(""))
        .map_err(|e| VaultError::Corrupt(format!("encrypted_key hex: {e}")))?;
    if ct.len() < 32 {
        return Err(
            VaultError::Corrupt(format!("encrypted_key: too short ({} bytes)", ct.len())).into(),
        );
    }

    let tag_hex = keywrap["tag"].as_str().unwrap_or("");
    let tag_bytes =
        hex::decode(tag_hex).map_err(|e| VaultError::Corrupt(format!("tag hex: {e}")))?;
    if tag_bytes.len() != 16 {
        return Err(VaultError::Corrupt("invalid tag length".into()).into());
    }
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&tag_bytes);

    Ok(KeywrapData {
        ephemeral_public: eph_pub,
        encrypted_key: ct,
        tag,
        suite,
    })
}

/// Build the JSON payload for a per-device Root Key wrap, choosing hybrid when
/// `hybrid_pub` is supplied and enforcing the local sticky PQ ratchet when present.
pub fn build_device_keywrap_json(
    vault_path: Option<&Path>,
    device_id: Uuid,
    root_key: &RootKey,
    classic_pub: &x25519_dalek::PublicKey,
    hybrid_pub: Option<&[u8]>,
) -> Result<serde_json::Value, BaluardError> {
    if let Some(vp) = vault_path {
        let ratchet = crate::vault::pq_ratchet::PqRatchetState::load_or_default(vp)?;
        ratchet.ensure_device_not_downgraded(&device_id, hybrid_pub)?;
    }
    let wrapped = hpke_wrap::wrap_for_recipient(
        root_key.as_bytes(),
        classic_pub,
        hybrid_pub,
        "root-key-keywrap",
    )?;
    let mut doc = serde_json::json!({
        "device_id": device_id.to_string(),
        "ephemeral_public": hex::encode(wrapped.ephemeral_public),
        "encrypted_key": hex::encode(wrapped.encrypted_key),
        "tag": hex::encode(wrapped.tag),
    });
    if let Some(suite) = wrapped.suite {
        doc["suite"] = serde_json::to_value(suite)
            .map_err(|e| VaultError::Metadata(format!("serialize keywrap suite: {e}")))?;
    }
    Ok(doc)
}

/// Write `meta/keywrap/<device_id>.json` atomically using hybrid wrapping when
/// `hybrid_pub` is present, and record the device in `meta/pq-ratchet.json`.
pub fn write_device_keywrap(
    vault_path: &Path,
    device_id: Uuid,
    root_key: &RootKey,
    classic_pub: &x25519_dalek::PublicKey,
    hybrid_pub: Option<&[u8]>,
) -> Result<(), BaluardError> {
    let doc = build_device_keywrap_json(
        Some(vault_path),
        device_id,
        root_key,
        classic_pub,
        hybrid_pub,
    )?;
    super::write_vault_file(
        &vault_path.join(format!("meta/keywrap/{device_id}.json")),
        serde_json::to_string_pretty(&doc)
            .map_err(|e| VaultError::Metadata(format!("serialize keywrap: {e}")))?
            .as_bytes(),
    )
    .map_err(|e| BaluardError::from(VaultError::Metadata(format!("write keywrap: {e}"))))?;

    if hybrid_pub.is_some() {
        let mut ratchet = crate::vault::pq_ratchet::PqRatchetState::load_or_default(vault_path)?;
        let changed = ratchet.mark_has_hybrid() | ratchet.record_hybrid_device(device_id);
        if changed {
            ratchet.save(vault_path)?;
        }
    }
    Ok(())
}

/// Unwrap the Root Key from `meta/recovery.json` JSON text using `phrase`,
/// dispatching cleanly on `suite` (`None` = classic, `Some(Hybrid)` = X-Wing).
pub fn unwrap_recovery_json(
    recovery_json_str: &str,
    phrase: &RecoveryPhrase,
) -> Result<RootKey, BaluardError> {
    let kw = parse_keywrap_json(recovery_json_str)?;
    let classic_secret = phrase.derive_classic_x25519_secret();
    let hybrid_seed: Option<Zeroizing<[u8; 32]>> =
        matches!(kw.suite, Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768))
            .then(|| phrase.derive_hybrid_keypair().0);
    let mut root_key_bytes = hpke_wrap::unwrap_for_recipient(
        kw.suite,
        &kw.ephemeral_public,
        &kw.encrypted_key,
        &kw.tag,
        &classic_secret,
        hybrid_seed.as_deref().map(|z| z.as_slice()),
        "recovery-keywrap",
    )?;
    let rk_arr: Zeroizing<[u8; 64]> = Zeroizing::new(
        root_key_bytes
            .as_slice()
            .try_into()
            .map_err(|_| VaultError::Corrupt("unwrapped root key not 64 bytes".into()))?,
    );
    zeroize::Zeroize::zeroize(&mut root_key_bytes);
    Ok(RootKey::from_bytes(*rk_arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a valid keywrap JSON blob with deterministic hex fields.
    fn sample_json() -> String {
        serde_json::json!({
            "ephemeral_public": hex::encode([0xAAu8; 32]),
            "encrypted_key": hex::encode([0xBBu8; 64]),
            "tag": hex::encode([0xCCu8; 16]),
        })
        .to_string()
    }

    #[test]
    fn parse_valid_keywrap() {
        let data = parse_keywrap_json(&sample_json()).expect("valid");
        assert_eq!(data.ephemeral_public, vec![0xAA; 32]);
        assert_eq!(data.encrypted_key.len(), 64);
        assert_eq!(data.tag, [0xCC; 16]);
    }

    #[test]
    fn parse_rejects_short_ephemeral_public() {
        let json = serde_json::json!({
            "ephemeral_public": hex::encode([0xAA; 16]), // too short
            "encrypted_key": hex::encode([0xBB; 64]),
            "tag": hex::encode([0xCC; 16]),
        })
        .to_string();
        let err = parse_keywrap_json(&json).unwrap_err();
        assert!(
            err.to_string().contains("ephemeral_public"),
            "expected ephemeral_public error: {err}"
        );
    }

    #[test]
    fn parse_rejects_short_encrypted_key() {
        let json = serde_json::json!({
            "ephemeral_public": hex::encode([0xAA; 32]),
            "encrypted_key": hex::encode([0xBB; 8]), // too short (<32)
            "tag": hex::encode([0xCC; 16]),
        })
        .to_string();
        let err = parse_keywrap_json(&json).unwrap_err();
        assert!(
            err.to_string().contains("encrypted_key"),
            "expected encrypted_key error: {err}"
        );
    }

    #[test]
    fn parse_rejects_bad_tag_length() {
        let json = serde_json::json!({
            "ephemeral_public": hex::encode([0xAA; 32]),
            "encrypted_key": hex::encode([0xBB; 64]),
            "tag": hex::encode([0xCC; 8]), // too short
        })
        .to_string();
        let err = parse_keywrap_json(&json).unwrap_err();
        assert!(err.to_string().contains("tag"), "expected tag error: {err}");
    }

    #[test]
    fn parse_rejects_invalid_hex() {
        let json = serde_json::json!({
            "ephemeral_public": "not-valid-hex",
            "encrypted_key": hex::encode([0xBB; 64]),
            "tag": hex::encode([0xCC; 16]),
        })
        .to_string();
        let err = parse_keywrap_json(&json).unwrap_err();
        assert!(err.to_string().contains("hex"), "expected hex error: {err}");
    }

    #[test]
    fn parse_rejects_malformed_json() {
        let err = parse_keywrap_json("{not json").unwrap_err();
        assert!(
            err.to_string().contains("keywrap json"),
            "expected json error: {err}"
        );
    }

    #[test]
    fn parse_accepts_hybrid_suite_and_rejects_unknown_suite_before_kem_length() {
        let hybrid_json = serde_json::json!({
            "ephemeral_public": hex::encode([0xAAu8; 1120]),
            "encrypted_key": hex::encode([0xBBu8; 64]),
            "tag": hex::encode([0xCCu8; 16]),
            "suite": "HybridX25519MlKem768",
        })
        .to_string();
        let parsed = parse_keywrap_json(&hybrid_json).expect("hybrid keywrap should parse in PQ-1");
        assert_eq!(
            parsed.suite,
            Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768)
        );
        assert_eq!(parsed.ephemeral_public.len(), 1120);

        let unknown_json = serde_json::json!({
            "ephemeral_public": hex::encode([0xAAu8; 2048]),
            "encrypted_key": hex::encode([0xBBu8; 64]),
            "tag": hex::encode([0xCCu8; 16]),
            "suite": "FutureSuite99",
        })
        .to_string();
        let err = parse_keywrap_json(&unknown_json).unwrap_err();
        assert!(
            err.to_string().contains("update Baluard"),
            "expected update-needed error instead of KEM length failure: {err}"
        );
    }
}
