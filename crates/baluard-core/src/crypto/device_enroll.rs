//! Persistent device-enrollment cryptography over the message bus (ADR 0120).
//!
//! Uses an 8-character Crockford base32 verification code mixed with an
//! HKDF subkey of `KEK` so offline code grinding requires the master password,
//! and produces a KEK-keyed MAC artifact (`meta/enrollments/<id>.approval`)
//! so a newly cloning device can verify `meta/keywrap/<id>.json`,
//! `meta/rk-canary.enc`, and `meta/devices.json` before trusting `main`.

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::crypto::standalone_access::normalize_code;
use crate::device_manager::EnrollmentPayload;
use crate::error::CryptoError;
use crate::sync::msgbus::canonical;
use crate::vault::manifest::DeviceEntry;

type HmacSha256 = Hmac<Sha256>;

const ENROLL_CODE_SALT_PREFIX: &[u8] = b"baluard-enroll-code-v1";
const ENROLL_REQ_INFO: &[u8] = b"baluard-enroll-req-v1";
const ENROLL_APPROVE_INFO: &[u8] = b"baluard-enroll-approve-v1";

/// Version 1 of the KEK-keyed approval artifact written to `meta/enrollments/<id>.approval`.
pub const ENROLL_APPROVAL_VERSION: u32 = 1;

/// KEK-authenticated approval artifact committed on `main` by the approving Owner
/// device so the newly enrolled device can verify `keywrap`, `rk-canary.enc`, and its
/// roster entry against substitution on initial clone (ADR 0120).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollApprovalArtifact {
    pub version: u32,
    pub vault_id: String,
    pub epoch: u64,
    pub device_id: Uuid,
    pub keywrap_sha256: String,
    pub rk_canary_sha256: String,
    pub device_entry: DeviceEntry,
    pub mac: String,
}

fn derive_enroll_req_kek_subkey(kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(ENROLL_REQ_INFO, subkey.as_mut())
        .map_err(|e| CryptoError::KdfFailed(format!("hkdf enroll req: {e}")))?;
    Ok(subkey)
}

fn derive_enroll_approve_key(kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(ENROLL_APPROVE_INFO, subkey.as_mut())
        .map_err(|e| CryptoError::KdfFailed(format!("hkdf enroll approve: {e}")))?;
    Ok(subkey)
}

fn derive_enroll_code_key(
    kek: &[u8; 32],
    code: &str,
    vault_id: &str,
    nonce: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let normalized = normalize_code(code)?;
    let kek_subkey = derive_enroll_req_kek_subkey(kek)?;

    let mut hasher = Sha256::new();
    hasher.update(ENROLL_CODE_SALT_PREFIX);
    hasher.update(vault_id.as_bytes());
    hasher.update(nonce);
    let salt: [u8; 32] = hasher.finalize().into();

    let mut ikm = Zeroizing::new(Vec::with_capacity(normalized.len() + 32));
    ikm.extend_from_slice(normalized.as_bytes());
    ikm.extend_from_slice(kek_subkey.as_ref());

    let params = Params::new(19_456, 2, 1, Some(32))
        .map_err(|e| CryptoError::KdfFailed(format!("argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&ikm, &salt, key.as_mut())
        .map_err(|e| CryptoError::KdfFailed(format!("argon2 enroll code kdf: {e}")))?;
    Ok(key)
}

fn prepare_request_mac(
    kek: &[u8; 32],
    code: &str,
    payload: &EnrollmentPayload,
    at: u64,
) -> Result<HmacSha256, CryptoError> {
    let vault_id = payload
        .vault_id
        .as_deref()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            CryptoError::KdfParamsInvalid("enrollment payload missing vault_id".into())
        })?;
    let nonce = hex::decode(&payload.nonce)
        .map_err(|_| CryptoError::KdfParamsInvalid("enrollment payload invalid nonce hex".into()))?;
    if nonce.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: nonce.len(),
        });
    }
    let payload_val = serde_json::to_value(payload)
        .map_err(|e| CryptoError::KdfParamsInvalid(format!("serialize payload: {e}")))?;
    let payload_canon = canonical(&payload_val)
        .map_err(|e| CryptoError::KdfParamsInvalid(format!("canonical payload: {e}")))?;

    let key = derive_enroll_code_key(kek, code, vault_id, &nonce)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("hmac init: {e}")))?;
    mac.update(ENROLL_REQ_INFO);
    mac.update(payload_canon.as_bytes());
    mac.update(&at.to_be_bytes());
    Ok(mac)
}

/// Compute the 32-byte KEK+code-keyed tag over the full `EnrollmentPayload` and `at`.
pub fn compute_enroll_request_tag(
    kek: &[u8; 32],
    code: &str,
    payload: &EnrollmentPayload,
    at: u64,
) -> Result<[u8; 32], CryptoError> {
    let mac = prepare_request_mac(kek, code, payload, at)?;
    Ok(mac.finalize().into_bytes().into())
}

/// Constant-time verification of an `enroll.request` tag against `kek` and `code`.
pub fn verify_enroll_request_tag(
    kek: &[u8; 32],
    code: &str,
    payload: &EnrollmentPayload,
    at: u64,
    tag: &[u8],
) -> Result<bool, CryptoError> {
    if tag.len() != 32 {
        return Ok(false);
    }
    let mac = prepare_request_mac(kek, code, payload, at)?;
    Ok(mac.verify_slice(tag).is_ok())
}

fn canonical_device_entry(entry: &DeviceEntry) -> Result<String, CryptoError> {
    let entry_val = serde_json::to_value(entry)
        .map_err(|e| CryptoError::KdfParamsInvalid(format!("serialize device entry: {e}")))?;
    canonical(&entry_val)
        .map_err(|e| CryptoError::KdfParamsInvalid(format!("canonical device entry: {e}")))
}

fn prepare_approval_mac(
    kek: &[u8; 32],
    vault_id: &str,
    epoch: u64,
    device_id: Uuid,
    keywrap_sha256: &str,
    rk_canary_sha256: &str,
    entry_canon: &str,
) -> Result<HmacSha256, CryptoError> {
    let key = derive_enroll_approve_key(kek)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("hmac init: {e}")))?;
    mac.update(ENROLL_APPROVE_INFO);
    mac.update(&(vault_id.len() as u64).to_be_bytes());
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(device_id.as_bytes());
    mac.update(keywrap_sha256.as_bytes());
    mac.update(rk_canary_sha256.as_bytes());
    mac.update(&(entry_canon.len() as u64).to_be_bytes());
    mac.update(entry_canon.as_bytes());
    Ok(mac)
}

/// Build a KEK-MAC approval artifact for `meta/enrollments/<device_id>.approval`.
pub fn build_enroll_approval_artifact(
    kek: &[u8; 32],
    vault_id: &str,
    epoch: u64,
    device_id: Uuid,
    keywrap_bytes: &[u8],
    rk_canary_bytes: &[u8],
    device_entry: &DeviceEntry,
) -> Result<EnrollApprovalArtifact, CryptoError> {
    let keywrap_sha256 = hex::encode(Sha256::digest(keywrap_bytes));
    let rk_canary_sha256 = hex::encode(Sha256::digest(rk_canary_bytes));
    let entry_canon = canonical_device_entry(device_entry)?;
    let mac = prepare_approval_mac(
        kek,
        vault_id,
        epoch,
        device_id,
        &keywrap_sha256,
        &rk_canary_sha256,
        &entry_canon,
    )?;
    let mac_bytes: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(EnrollApprovalArtifact {
        version: ENROLL_APPROVAL_VERSION,
        vault_id: vault_id.to_string(),
        epoch,
        device_id,
        keywrap_sha256,
        rk_canary_sha256,
        device_entry: device_entry.clone(),
        mac: hex::encode(mac_bytes),
    })
}

/// Verify a KEK-MAC approval artifact against the local KEK and pulled `main` files.
#[allow(clippy::too_many_arguments)]
pub fn verify_enroll_approval_artifact(
    kek: &[u8; 32],
    artifact: &EnrollApprovalArtifact,
    expected_vault_id: &str,
    expected_epoch: u64,
    expected_device_id: Uuid,
    keywrap_bytes: &[u8],
    rk_canary_bytes: &[u8],
    expected_device_entry: &DeviceEntry,
) -> Result<bool, CryptoError> {
    if artifact.version != ENROLL_APPROVAL_VERSION
        || artifact.vault_id != expected_vault_id
        || artifact.epoch != expected_epoch
        || artifact.device_id != expected_device_id
    {
        return Ok(false);
    }
    let actual_entry = canonical_device_entry(expected_device_entry)?;
    let artifact_entry = canonical_device_entry(&artifact.device_entry)?;
    if actual_entry != artifact_entry {
        return Ok(false);
    }
    let actual_kw_sha = hex::encode(Sha256::digest(keywrap_bytes));
    let actual_rk_sha = hex::encode(Sha256::digest(rk_canary_bytes));
    if artifact.keywrap_sha256 != actual_kw_sha || artifact.rk_canary_sha256 != actual_rk_sha {
        return Ok(false);
    }
    let Ok(provided_mac) = hex::decode(&artifact.mac) else {
        return Ok(false);
    };
    if provided_mac.len() != 32 {
        return Ok(false);
    }
    let mac = prepare_approval_mac(
        kek,
        expected_vault_id,
        expected_epoch,
        expected_device_id,
        &actual_kw_sha,
        &actual_rk_sha,
        &actual_entry,
    )?;
    Ok(mac.verify_slice(&provided_mac).is_ok())
}

/// Write `meta/keywrap/<device_id>.json` from hex-encoded public keys.
pub fn write_remote_device_keywrap(
    vault_path: &std::path::Path,
    device_id: Uuid,
    root_key: &crate::keys::RootKey,
    enc_pk_hex: &str,
    hybrid_pk_hex: Option<&str>,
) -> Result<(), crate::error::BaluardError> {
    let enc_pk_bytes: [u8; 32] = hex::decode(enc_pk_hex)
        .map_err(|e| crate::error::VaultError::Metadata(format!("enc pk hex: {e}")))?
        .try_into()
        .map_err(|_| crate::error::VaultError::Metadata("enc pk length".into()))?;
    let classic_pub = x25519_dalek::PublicKey::from(enc_pk_bytes);
    let hybrid_pub = hybrid_pk_hex
        .map(hex::decode)
        .transpose()
        .map_err(|e| crate::error::VaultError::Metadata(format!("hybrid pk hex: {e}")))?;
    crate::vault::keywrap::write_device_keywrap(
        vault_path,
        device_id,
        root_key,
        &classic_pub,
        hybrid_pub.as_deref(),
    )
}

/// Unwrap `meta/keywrap/<device_id>.json` bytes using the local device private keys.
pub fn unwrap_device_keywrap(
    keywrap_bytes: &[u8],
    x25519_secret_bytes: &[u8; 32],
    hybrid_seed: Option<&[u8]>,
) -> Result<crate::keys::RootKey, crate::error::BaluardError> {
    let kw_str = std::str::from_utf8(keywrap_bytes)
        .map_err(|e| crate::error::VaultError::Corrupt(format!("keywrap utf8: {e}")))?;
    let kw = crate::vault::keywrap::parse_keywrap_json(kw_str)?;
    let x25519_secret = x25519_dalek::StaticSecret::from(*x25519_secret_bytes);
    let unwrapped = Zeroizing::new(crate::crypto::hpke_wrap::unwrap_for_recipient(
        kw.suite,
        &kw.ephemeral_public,
        &kw.encrypted_key,
        &kw.tag,
        &x25519_secret,
        hybrid_seed,
        "root-key-keywrap",
    )?);
    let rk_arr: Zeroizing<[u8; 64]> = Zeroizing::new(
        unwrapped
            .as_slice()
            .try_into()
            .map_err(|_| crate::error::VaultError::Corrupt("unwrapped root key not 64 bytes".into()))?,
    );
    Ok(crate::keys::RootKey::from_bytes(*rk_arr))
}

/// Sanitize and length-cap an untrusted device name before storing in `EnrollmentPayload`.
pub fn sanitize_device_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(128)
        .collect();
    if cleaned.is_empty() {
        "Baluard Device".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::manifest::DeviceEntry;

    fn sample_payload() -> EnrollmentPayload {
        EnrollmentPayload {
            device_id: Uuid::new_v4(),
            encryption_public_key: hex::encode([0x11u8; 32]),
            signing_public_key: hex::encode([0x22u8; 32]),
            timestamp: 1_800_000_000,
            nonce: hex::encode([0x33u8; 32]),
            name: "Mobile B".into(),
            vault_id: Some("vault-123".into()),
            epoch: Some(3),
            registry_version: Some(5),
            hybrid_encryption_public_key: Some(hex::encode([0x44u8; 1216])),
            pq_signing_public_key: None,
            sig_algo: 0,
        }
    }

    fn sample_entry(device_id: Uuid) -> DeviceEntry {
        DeviceEntry {
            device_id,
            name: "Mobile B".into(),
            encryption_public_key: hex::encode([0x11u8; 32]),
            signing_public_key: hex::encode([0x22u8; 32]),
            hybrid_encryption_public_key: Some(hex::encode([0x44u8; 1216])),
            hybrid_signing_public_key: None,
            enrolled_at: 1_800_000_000,
            last_seen_epoch: 3,
            enrolled_by: Some(Uuid::new_v4()),
            extra: serde_json::Map::new(),
        }
    }

    #[test]
    fn request_tag_roundtrip_and_tamper_checks() {
        let kek = [0xAAu8; 32];
        let payload = sample_payload();
        let code = "ABCD-2345";
        let at = 1_800_000_010;
        let tag = compute_enroll_request_tag(&kek, code, &payload, at).unwrap();

        assert!(verify_enroll_request_tag(&kek, "abcd2345", &payload, at, &tag).unwrap());
        assert!(!verify_enroll_request_tag(&kek, "WXYZ-9999", &payload, at, &tag).unwrap());
        assert!(!verify_enroll_request_tag(&[0xBBu8; 32], code, &payload, at, &tag).unwrap());
        assert!(!verify_enroll_request_tag(&kek, code, &payload, at + 1, &tag).unwrap());

        let mut tampered = payload.clone();
        tampered.name = "Evil Device".into();
        assert!(!verify_enroll_request_tag(&kek, code, &tampered, at, &tag).unwrap());
    }

    #[test]
    fn approval_artifact_roundtrip_and_substitution_rejected() {
        let kek = [0x55u8; 32];
        let device_id = Uuid::new_v4();
        let entry = sample_entry(device_id);
        let kw = b"keywrap-bytes";
        let rk = b"rk-canary-bytes";

        let art = build_enroll_approval_artifact(&kek, "vault-123", 3, device_id, kw, rk, &entry)
            .unwrap();

        assert!(
            verify_enroll_approval_artifact(&kek, &art, "vault-123", 3, device_id, kw, rk, &entry)
                .unwrap()
        );
        // Keywrap substitution rejected
        assert!(
            !verify_enroll_approval_artifact(
                &kek,
                &art,
                "vault-123",
                3,
                device_id,
                b"forged-kw",
                rk,
                &entry
            )
            .unwrap()
        );
        // Canary substitution rejected
        assert!(
            !verify_enroll_approval_artifact(
                &kek,
                &art,
                "vault-123",
                3,
                device_id,
                kw,
                b"forged-rk",
                &entry
            )
            .unwrap()
        );
        // Wrong KEK rejected
        assert!(
            !verify_enroll_approval_artifact(
                &[0x66u8; 32],
                &art,
                "vault-123",
                3,
                device_id,
                kw,
                rk,
                &entry
            )
            .unwrap()
        );
        // Tampered DeviceEntry rejected
        let mut tampered_entry = entry.clone();
        tampered_entry.name = "Tampered Name".into();
        assert!(
            !verify_enroll_approval_artifact(
                &kek,
                &art,
                "vault-123",
                3,
                device_id,
                kw,
                rk,
                &tampered_entry
            )
            .unwrap()
        );
    }

    #[test]
    fn sanitize_device_name_strips_controls_and_caps_length() {
        assert_eq!(sanitize_device_name("  \n\t "), "Baluard Device");
        assert_eq!(sanitize_device_name("Pixel\x00 9\nPro"), "Pixel 9Pro");
        let long = "x".repeat(200);
        assert_eq!(sanitize_device_name(&long).len(), 128);
    }
}
