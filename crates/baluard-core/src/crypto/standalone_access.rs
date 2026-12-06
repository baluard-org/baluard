//! Ephemeral standalone access-request cryptography (ADR 0119).
//!
//! Uses an 8-character Crockford base32 verification code (40 bits) keyed
//! with Argon2id + HMAC-SHA256 to bind the requester's hybrid X-Wing
//! ephemeral public key, and seals the Root Key with hybrid X-Wing HPKE
//! plus an HMAC derived from the approver's KEK so both the master password
//! and a trusted device approval are enforced cryptographically.

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use hpke::OpModeR;
use hpke::OpModeS;
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, Serializable};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::hpke_wrap::{
    HYBRID_ENCAPPED_LEN, HYBRID_PRIVATE_KEY_LEN, HYBRID_PUBLIC_KEY_LEN,
};
use crate::error::CryptoError;

type HmacSha256 = Hmac<Sha256>;

pub const CODE_LEN: usize = 8;
pub const NONCE_LEN: usize = 16;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const GRANT_INFO_PREFIX: &[u8] = b"baluard-access-grant-v1";
const CODE_SALT_PREFIX: &[u8] = b"baluard-access-code-v1";
const CODE_KEK_INFO: &[u8] = b"baluard-access-code-kek-v1";
const REQ_TAG_PREFIX: &[u8] = b"baluard-access-req-v1";

/// Generate a random 8-character Crockford base32 code (40 bits).
pub fn generate_code() -> Result<Zeroizing<String>, CryptoError> {
    let mut bytes = [0u8; CODE_LEN];
    getrandom::fill(&mut bytes).map_err(|e| CryptoError::KdfFailed(format!("os entropy: {e}")))?;
    let mut out = String::with_capacity(CODE_LEN);
    for b in bytes {
        out.push(CROCKFORD[(b & 0x1f) as usize] as char);
    }
    Ok(Zeroizing::new(out))
}

/// Normalize a user-typed Crockford base32 code (uppercase, no hyphens/spaces, O->0, I/L->1).
pub fn normalize_code(raw: &str) -> Result<Zeroizing<String>, CryptoError> {
    let mut out = String::with_capacity(CODE_LEN);
    for ch in raw.chars() {
        if ch == '-' || ch.is_whitespace() {
            continue;
        }
        if !ch.is_ascii() {
            return Err(CryptoError::KdfParamsInvalid(
                "verification code contains invalid characters".into(),
            ));
        }
        let mapped = match ch.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c if CROCKFORD.contains(&(c as u8)) => c,
            _ => {
                return Err(CryptoError::KdfParamsInvalid(
                    "verification code contains invalid characters".into(),
                ));
            }
        };
        out.push(mapped);
    }
    if out.len() != CODE_LEN {
        return Err(CryptoError::KdfParamsInvalid(format!(
            "verification code must be {CODE_LEN} characters"
        )));
    }
    Ok(Zeroizing::new(out))
}

fn derive_code_kek_subkey(kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut subkey = Zeroizing::new([0u8; 32]);
    hk.expand(CODE_KEK_INFO, subkey.as_mut())
        .map_err(|e| CryptoError::KdfFailed(format!("hkdf access code kek: {e}")))?;
    Ok(subkey)
}

fn derive_code_key(
    kek: &[u8; 32],
    code: &str,
    vault_id: &str,
    nonce: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let normalized = normalize_code(code)?;
    let kek_subkey = derive_code_kek_subkey(kek)?;
    let mut hasher = Sha256::new();
    hasher.update(CODE_SALT_PREFIX);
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
        .map_err(|e| CryptoError::KdfFailed(format!("argon2 code kdf: {e}")))?;
    Ok(key)
}

/// Compute the 32-byte KEK+Argon2id+HMAC tag binding an `access.request` to `code`.
pub fn compute_request_tag(
    kek: &[u8; 32],
    code: &str,
    vault_id: &str,
    epoch: u64,
    at: u64,
    eph_pub: &[u8],
    nonce: &[u8],
) -> Result<[u8; 32], CryptoError> {
    if eph_pub.len() != HYBRID_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: HYBRID_PUBLIC_KEY_LEN,
            actual: eph_pub.len(),
        });
    }
    if nonce.len() != NONCE_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: NONCE_LEN,
            actual: nonce.len(),
        });
    }
    let key = derive_code_key(kek, code, vault_id, nonce)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("hmac init: {e}")))?;
    mac.update(REQ_TAG_PREFIX);
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&at.to_be_bytes());
    mac.update(eph_pub);
    mac.update(nonce);
    Ok(mac.finalize().into_bytes().into())
}

/// Constant-time verification of an `access.request` tag against a typed code and KEK.
#[allow(clippy::too_many_arguments)] // parameters mirror the HMAC tag field order (wire format)
pub fn verify_request_tag(
    kek: &[u8; 32],
    code: &str,
    vault_id: &str,
    epoch: u64,
    at: u64,
    eph_pub: &[u8],
    nonce: &[u8],
    expected_tag: &[u8],
) -> Result<bool, CryptoError> {
    if expected_tag.len() != 32 {
        return Ok(false);
    }
    let key = derive_code_key(kek, code, vault_id, nonce)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("hmac init: {e}")))?;
    mac.update(REQ_TAG_PREFIX);
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&at.to_be_bytes());
    mac.update(eph_pub);
    mac.update(nonce);
    Ok(mac.verify_slice(expected_tag).is_ok())
}

fn derive_grant_mac_key(kek: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(GRANT_INFO_PREFIX, out.as_mut())
        .map_err(|e| CryptoError::KdfFailed(format!("grant mac hkdf: {e}")))?;
    Ok(out)
}

fn grant_aad(vault_id: &str, epoch: u64, req_id: &str) -> Vec<u8> {
    let mut aad =
        Vec::with_capacity(GRANT_INFO_PREFIX.len() + 4 + vault_id.len() + 8 + 4 + req_id.len());
    aad.extend_from_slice(GRANT_INFO_PREFIX);
    aad.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(req_id.as_bytes());
    aad
}

fn grant_info(vault_id: &str, epoch: u64, req_id: &str, eph_pub_hash: &[u8; 32]) -> Vec<u8> {
    let mut info = Vec::with_capacity(
        GRANT_INFO_PREFIX.len() + 4 + vault_id.len() + 8 + 4 + req_id.len() + 32,
    );
    info.extend_from_slice(GRANT_INFO_PREFIX);
    info.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
    info.extend_from_slice(vault_id.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
    info.extend_from_slice(req_id.as_bytes());
    info.extend_from_slice(eph_pub_hash);
    info
}

fn compute_grant_mac(
    kek: &[u8; 32],
    vault_id: &str,
    epoch: u64,
    req_id: &str,
    eph_pub_hash: &[u8; 32],
    root_key: &[u8; 64],
) -> Result<[u8; 32], CryptoError> {
    let mac_key = derive_grant_mac_key(kek)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mac_key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("grant mac init: {e}")))?;
    mac.update(&(vault_id.len() as u32).to_be_bytes());
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&(req_id.len() as u32).to_be_bytes());
    mac.update(req_id.as_bytes());
    mac.update(eph_pub_hash);
    mac.update(root_key);
    Ok(mac.finalize().into_bytes().into())
}

/// Seal `(RootKey || KEK-MAC)` to the requester's hybrid X-Wing ephemeral public key.
/// Returns `base64url_nopad(encapped_key || ct_with_tag)`.
pub fn seal_access_grant(
    eph_pub: &[u8],
    root_key: &[u8; 64],
    kek: &[u8; 32],
    vault_id: &str,
    epoch: u64,
    req_id: &str,
) -> Result<String, CryptoError> {
    if eph_pub.len() != HYBRID_PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: HYBRID_PUBLIC_KEY_LEN,
            actual: eph_pub.len(),
        });
    }
    let eph_pub_hash: [u8; 32] = Sha256::digest(eph_pub).into();
    let mac = compute_grant_mac(kek, vault_id, epoch, req_id, &eph_pub_hash, root_key)?;

    let mut plaintext = Zeroizing::new([0u8; 96]);
    plaintext[..64].copy_from_slice(root_key);
    plaintext[64..].copy_from_slice(&mac);

    let recip_pub = <XWingRejectNonContrib as hpke::kem::Kem>::PublicKey::from_bytes(eph_pub)
        .map_err(|e| CryptoError::HpkeFailed(format!("hybrid pubkey import: {e}")))?;
    let info = grant_info(vault_id, epoch, req_id, &eph_pub_hash);
    let aad = grant_aad(vault_id, epoch, req_id);

    let (encapped, ct_with_tag) = hpke::single_shot_seal::<
        AesGcm256,
        HkdfSha256,
        XWingRejectNonContrib,
    >(&OpModeS::Base, &recip_pub, &info, plaintext.as_ref(), &aad)
    .map_err(|e| CryptoError::HpkeFailed(format!("hybrid seal: {e}")))?;

    let mut blob = Vec::with_capacity(HYBRID_ENCAPPED_LEN + ct_with_tag.len());
    blob.extend_from_slice(&encapped.to_bytes());
    blob.extend_from_slice(&ct_with_tag);
    Ok(URL_SAFE_NO_PAD.encode(blob))
}

/// Decapsulate and verify `access.grant` using the ephemeral X-Wing seed and KEK.
pub fn open_access_grant(
    eph_seed: &[u8; HYBRID_PRIVATE_KEY_LEN],
    enc_b64: &str,
    kek: &[u8; 32],
    vault_id: &str,
    epoch: u64,
    req_id: &str,
) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let raw = URL_SAFE_NO_PAD
        .decode(enc_b64)
        .map_err(|e| CryptoError::UnwrapFailed(format!("grant enc base64: {e}")))?;
    if raw.len() != HYBRID_ENCAPPED_LEN + 96 + 16 {
        return Err(CryptoError::UnwrapFailed(
            "grant enc payload has invalid length".into(),
        ));
    }
    let (encapped_bytes, ct_with_tag) = raw.split_at(HYBRID_ENCAPPED_LEN);
    let encapped =
        <XWingRejectNonContrib as hpke::kem::Kem>::EncappedKey::from_bytes(encapped_bytes)
            .map_err(|e| CryptoError::HpkeFailed(format!("encapped import: {e}")))?;
    let sk = <XWingRejectNonContrib as hpke::kem::Kem>::PrivateKey::from_bytes(eph_seed)
        .map_err(|e| CryptoError::HpkeFailed(format!("hybrid seed import: {e}")))?;
    let pk = <XWingRejectNonContrib as hpke::kem::Kem>::sk_to_pk(&sk);
    let eph_pub_hash: [u8; 32] = Sha256::digest(pk.to_bytes()).into();

    let info = grant_info(vault_id, epoch, req_id, &eph_pub_hash);
    let aad = grant_aad(vault_id, epoch, req_id);
    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
            &OpModeR::Base,
            &sk,
            &encapped,
            &info,
            ct_with_tag,
            &aad,
        )
        .map_err(|e| CryptoError::UnwrapFailed(format!("grant hpke open: {e}")))?,
    );
    if plaintext.len() != 96 {
        return Err(CryptoError::UnwrapFailed(
            "grant plaintext length mismatch".into(),
        ));
    }
    let mut root_key = Zeroizing::new([0u8; 64]);
    root_key.copy_from_slice(&plaintext[..64]);
    let mac_key = derive_grant_mac_key(kek)?;
    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(mac_key.as_ref())
        .map_err(|e| CryptoError::KdfFailed(format!("grant mac init: {e}")))?;
    mac.update(&(vault_id.len() as u32).to_be_bytes());
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&(req_id.len() as u32).to_be_bytes());
    mac.update(req_id.as_bytes());
    mac.update(&eph_pub_hash);
    mac.update(&*root_key);
    mac.verify_slice(&plaintext[64..]).map_err(|_| {
        CryptoError::UnwrapFailed("grant master-password MAC verification failed".into())
    })?;
    Ok(root_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::hpke_wrap::generate_hybrid_keypair;

    #[test]
    fn code_normalization_and_tag_roundtrip() {
        let code = generate_code().unwrap();
        assert_eq!(code.len(), CODE_LEN);
        assert!(normalize_code("ŁBCD2345").is_err());
        let formatted = format!("{}-{}", &code[..4], &code[4..]).to_lowercase();
        let (_seed, eph_pub) = generate_hybrid_keypair();
        let nonce = [0x42u8; NONCE_LEN];
        let kek = [0x55u8; 32];
        let wrong_kek = [0x56u8; 32];
        let at = 1_700_000_000;
        let tag = compute_request_tag(&kek, &code, "vault-1", 3, at, &eph_pub, &nonce).unwrap();
        assert!(
            verify_request_tag(&kek, &formatted, "vault-1", 3, at, &eph_pub, &nonce, &tag).unwrap()
        );
        assert!(
            !verify_request_tag(&wrong_kek, &code, "vault-1", 3, at, &eph_pub, &nonce, &tag)
                .unwrap()
        );
        assert!(
            !verify_request_tag(&kek, "00000000", "vault-1", 3, at, &eph_pub, &nonce, &tag)
                .unwrap()
        );
        assert!(
            !verify_request_tag(&kek, &code, "vault-2", 3, at, &eph_pub, &nonce, &tag).unwrap()
        );
        assert!(
            !verify_request_tag(&kek, &code, "vault-1", 4, at, &eph_pub, &nonce, &tag).unwrap()
        );
        assert!(
            !verify_request_tag(&kek, &code, "vault-1", 3, at + 1, &eph_pub, &nonce, &tag).unwrap()
        );
    }

    #[test]
    fn grant_seal_and_open_enforces_kek_and_context() {
        let (seed, eph_pub) = generate_hybrid_keypair();
        let root_key = [0xAAu8; 64];
        let kek = [0x55u8; 32];
        let enc = seal_access_grant(&eph_pub, &root_key, &kek, "v1", 2, "req-abc").unwrap();

        let opened = open_access_grant(&seed, &enc, &kek, "v1", 2, "req-abc").unwrap();
        assert_eq!(&*opened, &root_key);

        let wrong_kek = [0x56u8; 32];
        assert!(open_access_grant(&seed, &enc, &wrong_kek, "v1", 2, "req-abc").is_err());
        assert!(open_access_grant(&seed, &enc, &kek, "v2", 2, "req-abc").is_err());
        assert!(open_access_grant(&seed, &enc, &kek, "v1", 3, "req-abc").is_err());
        assert!(open_access_grant(&seed, &enc, &kek, "v1", 2, "req-xyz").is_err());
    }
}
