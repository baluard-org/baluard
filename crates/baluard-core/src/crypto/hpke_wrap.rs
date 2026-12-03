//! HPKE-based key wrapping (DHKEM(X25519, HKDF-SHA256), AES-256-GCM).
//!
//! D3: Root Key wrapped per-device via HPKE with X25519.
//! D17: Org Key wrapped per-member via HPKE.
//! D18: Emergency access keys wrapped via HPKE.
//!
//! Implemented with the `hpke` crate (RFC 9180) single-shot API in Base mode
//! (no PSK, no sender auth). This retires the prior homegrown ECIES:
//!   - proper DHKEM key encap (kem_context binds BOTH ephemeral + recipient pubkeys)
//!   - HKDF-derived AEAD key + nonce (not raw DH bytes)
//!   - contributory check is part of DHKEM (rejects low-order points)
//!   - AAD flows through the HPKE context (callers still pass the wire AAD)
//!
//! Wire shape is unchanged: callers persist `{ ephemeral_public, encrypted_key, tag }`.
//! HPKE's single-shot seal returns ciphertext-with-tag-appended; we split it at
//! the boundary so existing on-disk `WrappedKeyEntry` files keep their 3-field
//! shape. The split is cosmetic: tag is always the last 16 bytes of the HPKE
//! ciphertext per RFC 9180 §6.1 (AES-256-GCM tag length = 16).

use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, aead::AesGcm256, kdf::HkdfSha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Whether this build understands hybrid (X-Wing) wraps. PQ-1 enables
/// hybrid X25519MLKEM768 key establishment (ADR 0117).
pub const HYBRID_WRAPS_SUPPORTED: bool = true;

/// PQ-0 gate: a suite other than the classic baseline is unopenable while
/// [`HYBRID_WRAPS_SUPPORTED`] is false.
pub fn validate_suite_supported(suite: Option<HpkeSuite>) -> Result<(), CryptoError> {
    match suite {
        None | Some(HpkeSuite::ClassicX25519) => Ok(()),
        Some(HpkeSuite::HybridX25519MlKem768) if HYBRID_WRAPS_SUPPORTED => Ok(()),
        Some(HpkeSuite::HybridX25519MlKem768) => Err(CryptoError::HybridWrapRequiresUpdate),
    }
}

/// Validate a raw JSON `"suite"` field before any KEM-length check so a future
/// hybrid/PQ wrap fails with `HybridWrapRequiresUpdate` rather than a byte-length error.
pub fn validate_suite_json_value(
    suite: Option<&serde_json::Value>,
) -> Result<Option<HpkeSuite>, CryptoError> {
    let parsed = match suite {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => match s.as_str() {
            "ClassicX25519" => Some(HpkeSuite::ClassicX25519),
            "HybridX25519MlKem768" => Some(HpkeSuite::HybridX25519MlKem768),
            _ => return Err(CryptoError::HybridWrapRequiresUpdate),
        },
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(1) => Some(HpkeSuite::ClassicX25519),
            Some(2) => Some(HpkeSuite::HybridX25519MlKem768),
            _ => return Err(CryptoError::HybridWrapRequiresUpdate),
        },
        Some(_) => return Err(CryptoError::HybridWrapRequiresUpdate),
    };
    validate_suite_supported(parsed)?;
    Ok(parsed)
}

/// Serde deserializer for optional `suite` fields on persisted key wraps.
pub fn deserialize_supported_suite<'de, D>(deserializer: D) -> Result<Option<HpkeSuite>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    let raw = Option::<serde_json::Value>::deserialize(deserializer)?;
    validate_suite_json_value(raw.as_ref()).map_err(serde::de::Error::custom)
}

/// AES-256-GCM tag length in bytes (RFC 9180 §6.1).
const GCM_TAG_LEN: usize = 16;

/// Hybrid X25519 + ML-KEM-768 (X-Wing) key and ciphertext sizes.
pub const HYBRID_PUBLIC_KEY_LEN: usize = 1216;
pub const HYBRID_PRIVATE_KEY_LEN: usize = 32;
pub const HYBRID_ENCAPPED_LEN: usize = 1120;

/// Versioned HPKE cipher suite identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[repr(u16)]
pub enum HpkeSuite {
    /// Classical baseline: DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-256-GCM.
    ClassicX25519 = 0x0001,
    /// Hybrid post-quantum: X25519MLKEM768 (X-Wing, rejecting non-contributory X25519)
    /// + HKDF-SHA256 + AES-256-GCM.
    HybridX25519MlKem768 = 0x0002,
}

impl HpkeSuite {
    pub const fn id(self) -> u16 {
        self as u16
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClassicX25519 => "ClassicX25519",
            Self::HybridX25519MlKem768 => "HybridX25519MlKem768",
        }
    }

    pub fn from_id(id: u16) -> Result<Self, CryptoError> {
        match id {
            0x0001 => Ok(Self::ClassicX25519),
            0x0002 => Ok(Self::HybridX25519MlKem768),
            _ => Err(CryptoError::HpkeFailed(format!(
                "unsupported HPKE suite id: {id:#06x}"
            ))),
        }
    }
}

/// Version of the `build_hpke_info` format, decoupled from `BALUARD_VERSION`
/// so future AEAD envelope bumps do not invalidate stored HPKE wraps.
const HPKE_WRAP_FORMAT_VERSION: u8 = 1;

/// Build structured, length-prefixed RFC 9180 `info` binding wrap format version,
/// suite ID, caller context, and (for hybrid wraps) a SHA-256 digest of the
/// recipient's hybrid public key so key-substitution transplants fail.
fn build_hpke_info(
    suite: HpkeSuite,
    context: &str,
    hybrid_recipient_pub: Option<&[u8]>,
) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let domain = b"baluard-hpke-wrap-v3";
    let ctx_bytes = context.as_bytes();
    let extra = if hybrid_recipient_pub.is_some() {
        40
    } else {
        0
    };
    let mut info = Vec::with_capacity(domain.len() + 1 + 2 + 8 + ctx_bytes.len() + extra);
    info.extend_from_slice(domain);
    info.push(HPKE_WRAP_FORMAT_VERSION);
    info.extend_from_slice(&suite.id().to_le_bytes());
    info.extend_from_slice(&(ctx_bytes.len() as u64).to_le_bytes());
    info.extend_from_slice(ctx_bytes);
    if let Some(pk) = hybrid_recipient_pub {
        let digest = Sha256::digest(pk);
        info.extend_from_slice(&(digest.len() as u64).to_le_bytes());
        info.extend_from_slice(&digest);
    }
    info
}

/// Result of HPKE key wrapping: (ephemeral_public_key, encrypted_key, auth_tag).
pub type WrapResult = Result<(Vec<u8>, Vec<u8>, [u8; 16]), CryptoError>;

/// Suite-tagged HPKE wrap output.
pub struct WrapOutput {
    pub ephemeral_public: Vec<u8>,
    pub encrypted_key: Vec<u8>,
    pub tag: [u8; 16],
    pub suite: Option<HpkeSuite>,
}

impl WrapOutput {
    /// Canonical serde suite string when explicitly tagged (None omits for classic v3 compat).
    pub fn suite_name(&self) -> Option<&'static str> {
        self.suite.map(HpkeSuite::as_str)
    }
}

/// Generate a new hybrid X25519MLKEM768 (X-Wing) keypair: `(private_seed, public_key_bytes)`.
pub fn generate_hybrid_keypair() -> (Zeroizing<[u8; HYBRID_PRIVATE_KEY_LEN]>, Vec<u8>) {
    let (sk, pk) = <XWingRejectNonContrib as hpke::kem::Kem>::gen_keypair();
    let mut seed = Zeroizing::new([0u8; HYBRID_PRIVATE_KEY_LEN]);
    sk.write_exact(&mut *seed);
    (seed, pk.to_bytes().to_vec())
}

/// Deterministically derive a hybrid X25519MLKEM768 (X-Wing) keypair from 32-byte IKM.
pub fn derive_hybrid_keypair_from_ikm(
    ikm: &[u8; 32],
) -> (Zeroizing<[u8; HYBRID_PRIVATE_KEY_LEN]>, Vec<u8>) {
    let (sk, pk) = <XWingRejectNonContrib as hpke::kem::Kem>::derive_keypair(ikm);
    let mut seed = Zeroizing::new([0u8; HYBRID_PRIVATE_KEY_LEN]);
    sk.write_exact(&mut *seed);
    (seed, pk.to_bytes().to_vec())
}

/// Compute the 1216-byte X-Wing public key from a 32-byte private seed.
pub fn hybrid_public_from_seed(
    seed: &[u8; HYBRID_PRIVATE_KEY_LEN],
) -> Result<Vec<u8>, CryptoError> {
    let sk = <XWingRejectNonContrib as hpke::kem::Kem>::PrivateKey::from_bytes(seed)
        .map_err(|e| CryptoError::HpkeFailed(format!("hybrid privkey import: {e}")))?;
    let pk = <XWingRejectNonContrib as hpke::kem::Kem>::sk_to_pk(&sk);
    Ok(pk.to_bytes().to_vec())
}

/// Generate a new X25519 keypair for device wrapping.
pub fn generate_x25519_keypair() -> (StaticSecret, PublicKey) {
    let mut secret_bytes = [0u8; 32];
    getrandom::fill(&mut secret_bytes).expect("os entropy");
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    (secret, public)
}

/// Wrap (encrypt) a key using HPKE with the recipient's X25519 public key.
///
/// Uses DHKEM(X25519, HKDF-SHA256) + AES-256-GCM in Base mode (RFC 9180).
/// `context` binds the wrap to its purpose and bindings (e.g.
/// `"keywrap:{vault_id}:{device_id}"`) — a wrap produced under one context
/// cannot be unwrapped under another (P7: wrap context binding).
/// Returns: (ephemeral_public_key, encrypted_key, auth_tag).
pub fn wrap_key(plaintext_key: &[u8], recipient_pub: &PublicKey, context: &str) -> WrapResult {
    let recip_pub_hpke =
        <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(recipient_pub.as_bytes())
            .map_err(|e| CryptoError::HpkeFailed(format!("recipient pubkey import: {e}")))?;

    let aad = format!("baluard-keywrap/{context}");
    let (encapped, ciphertext_with_tag) =
        hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &recip_pub_hpke,
            b"baluard-hpke-wrap-v2",
            plaintext_key,
            aad.as_bytes(),
        )
        .map_err(|e| CryptoError::HpkeFailed(format!("seal: {e}")))?;

    // Split ciphertext || tag (hpke returns them appended) into the on-disk
    // 3-field shape. Tag is always the final 16 bytes.
    if ciphertext_with_tag.len() < GCM_TAG_LEN {
        return Err(CryptoError::HpkeFailed(format!(
            "ciphertext too short: {} bytes",
            ciphertext_with_tag.len()
        )));
    }
    let ct_len = ciphertext_with_tag.len() - GCM_TAG_LEN;
    let mut tag = [0u8; GCM_TAG_LEN];
    tag.copy_from_slice(&ciphertext_with_tag[ct_len..]);

    // EncappedKey serializes to exactly the 32-byte ephemeral X25519 public key.
    let eph_pub_bytes = encapped.to_bytes().to_vec();

    Ok((eph_pub_bytes, ciphertext_with_tag[..ct_len].to_vec(), tag))
}

/// Unwrap (decrypt) a key using HPKE with the recipient's X25519 private key.
/// `context` must match the context used at seal time — a mismatch fails the
/// GCM tag check (P7: wrap context binding prevents transplants).
pub fn unwrap_key(
    ephemeral_pub_bytes: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    recipient_priv: &StaticSecret,
    context: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CryptoError> {
    if ephemeral_pub_bytes.len() != 32 {
        return Err(CryptoError::InvalidKeyLength {
            expected: 32,
            actual: ephemeral_pub_bytes.len(),
        });
    }

    // Reconstruct the HPKE EncappedKey from the serialized ephemeral pubkey.
    let encapped =
        <X25519HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(ephemeral_pub_bytes)
            .map_err(|e| CryptoError::HpkeFailed(format!("encapped import: {e}")))?;

    // Import the recipient's x25519_dalek private key into hpke's wrapper type.
    let priv_bytes = Zeroizing::new(recipient_priv.to_bytes());
    let recip_priv_hpke =
        <X25519HkdfSha256 as hpke::kem::Kem>::PrivateKey::from_bytes(&*priv_bytes)
            .map_err(|e| CryptoError::HpkeFailed(format!("recipient privkey import: {e}")))?;

    // Re-assemble ciphertext || tag (hpke expects them appended).
    let mut ct_with_tag = Zeroizing::new(Vec::with_capacity(ciphertext.len() + GCM_TAG_LEN));
    ct_with_tag.extend_from_slice(ciphertext);
    ct_with_tag.extend_from_slice(tag);

    let aad = format!("baluard-keywrap/{context}");
    let plaintext = hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
        &OpModeR::Base,
        &recip_priv_hpke,
        &encapped,
        b"baluard-hpke-wrap-v2",
        &ct_with_tag,
        aad.as_bytes(),
    )
    .map_err(|e| CryptoError::UnwrapFailed(format!("HPKE open: {e}")))?;

    Ok(Zeroizing::new(plaintext))
}

fn split_ct_and_tag(
    ciphertext_with_tag: Vec<u8>,
) -> Result<(Vec<u8>, [u8; GCM_TAG_LEN]), CryptoError> {
    if ciphertext_with_tag.len() < GCM_TAG_LEN {
        return Err(CryptoError::HpkeFailed(format!(
            "ciphertext too short: {} bytes",
            ciphertext_with_tag.len()
        )));
    }
    let ct_len = ciphertext_with_tag.len() - GCM_TAG_LEN;
    let mut tag = [0u8; GCM_TAG_LEN];
    tag.copy_from_slice(&ciphertext_with_tag[ct_len..]);
    Ok((ciphertext_with_tag[..ct_len].to_vec(), tag))
}

/// Wrap a key under an explicit [`HpkeSuite`] (`ClassicX25519` or `HybridX25519MlKem768`)
/// with structured `info` and `aad` context binding.
pub fn wrap_key_with_suite(
    suite: HpkeSuite,
    plaintext_key: &[u8],
    recipient_pub_bytes: &[u8],
    context: &str,
) -> WrapResult {
    let info = build_hpke_info(
        suite,
        context,
        matches!(suite, HpkeSuite::HybridX25519MlKem768).then_some(recipient_pub_bytes),
    );
    let aad = format!("baluard-keywrap/{context}");

    match suite {
        HpkeSuite::ClassicX25519 => {
            if recipient_pub_bytes.len() != 32 {
                return Err(CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: recipient_pub_bytes.len(),
                });
            }
            let recip_pub =
                <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(recipient_pub_bytes)
                    .map_err(|e| {
                        CryptoError::HpkeFailed(format!("recipient pubkey import: {e}"))
                    })?;
            let (encapped, ct_with_tag) =
                hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                    &OpModeS::Base,
                    &recip_pub,
                    &info,
                    plaintext_key,
                    aad.as_bytes(),
                )
                .map_err(|e| CryptoError::HpkeFailed(format!("seal: {e}")))?;
            let (ct, tag) = split_ct_and_tag(ct_with_tag)?;
            Ok((encapped.to_bytes().to_vec(), ct, tag))
        }
        HpkeSuite::HybridX25519MlKem768 => {
            if recipient_pub_bytes.len() != HYBRID_PUBLIC_KEY_LEN {
                return Err(CryptoError::InvalidKeyLength {
                    expected: HYBRID_PUBLIC_KEY_LEN,
                    actual: recipient_pub_bytes.len(),
                });
            }
            let recip_pub = <XWingRejectNonContrib as hpke::kem::Kem>::PublicKey::from_bytes(
                recipient_pub_bytes,
            )
            .map_err(|e| CryptoError::HpkeFailed(format!("hybrid pubkey import: {e}")))?;
            let (encapped, ct_with_tag) =
                hpke::single_shot_seal::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
                    &OpModeS::Base,
                    &recip_pub,
                    &info,
                    plaintext_key,
                    aad.as_bytes(),
                )
                .map_err(|e| CryptoError::HpkeFailed(format!("hybrid seal: {e}")))?;
            let (ct, tag) = split_ct_and_tag(ct_with_tag)?;
            Ok((encapped.to_bytes().to_vec(), ct, tag))
        }
    }
}

/// Unwrap a key sealed with [`wrap_key_with_suite`], verifying suite, `info`, and `aad`.
pub fn unwrap_key_with_suite(
    suite: HpkeSuite,
    encapped_bytes: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    recipient_priv_bytes: &[u8],
    context: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let aad = format!("baluard-keywrap/{context}");

    let mut ct_with_tag = Zeroizing::new(Vec::with_capacity(ciphertext.len() + GCM_TAG_LEN));
    ct_with_tag.extend_from_slice(ciphertext);
    ct_with_tag.extend_from_slice(tag);

    let plaintext = match suite {
        HpkeSuite::ClassicX25519 => {
            let info = build_hpke_info(suite, context, None);
            if encapped_bytes.len() != 32 {
                return Err(CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: encapped_bytes.len(),
                });
            }
            if recipient_priv_bytes.len() != 32 {
                return Err(CryptoError::InvalidKeyLength {
                    expected: 32,
                    actual: recipient_priv_bytes.len(),
                });
            }
            let encapped =
                <X25519HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(encapped_bytes)
                    .map_err(|e| CryptoError::HpkeFailed(format!("encapped import: {e}")))?;
            let recip_priv =
                <X25519HkdfSha256 as hpke::kem::Kem>::PrivateKey::from_bytes(recipient_priv_bytes)
                    .map_err(|e| {
                        CryptoError::HpkeFailed(format!("recipient privkey import: {e}"))
                    })?;
            hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &recip_priv,
                &encapped,
                &info,
                &ct_with_tag,
                aad.as_bytes(),
            )
            .map_err(|e| CryptoError::UnwrapFailed(format!("HPKE open: {e}")))?
        }
        HpkeSuite::HybridX25519MlKem768 => {
            if encapped_bytes.len() != HYBRID_ENCAPPED_LEN {
                return Err(CryptoError::InvalidKeyLength {
                    expected: HYBRID_ENCAPPED_LEN,
                    actual: encapped_bytes.len(),
                });
            }
            if recipient_priv_bytes.len() != HYBRID_PRIVATE_KEY_LEN {
                return Err(CryptoError::InvalidKeyLength {
                    expected: HYBRID_PRIVATE_KEY_LEN,
                    actual: recipient_priv_bytes.len(),
                });
            }
            let encapped =
                <XWingRejectNonContrib as hpke::kem::Kem>::EncappedKey::from_bytes(encapped_bytes)
                    .map_err(|e| CryptoError::HpkeFailed(format!("hybrid encapped import: {e}")))?;
            let recip_priv = <XWingRejectNonContrib as hpke::kem::Kem>::PrivateKey::from_bytes(
                recipient_priv_bytes,
            )
            .map_err(|e| CryptoError::HpkeFailed(format!("hybrid privkey import: {e}")))?;
            let recip_pub = <XWingRejectNonContrib as hpke::kem::Kem>::sk_to_pk(&recip_priv);
            let recip_pub_bytes = recip_pub.to_bytes();
            let info = build_hpke_info(suite, context, Some(recip_pub_bytes.as_slice()));
            hpke::single_shot_open::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
                &OpModeR::Base,
                &recip_priv,
                &encapped,
                &info,
                &ct_with_tag,
                aad.as_bytes(),
            )
            .map_err(|e| CryptoError::UnwrapFailed(format!("hybrid HPKE open: {e}")))?
        }
    };

    Ok(Zeroizing::new(plaintext))
}

/// Wrap `plaintext_key` to a recipient using hybrid X25519MLKEM768 when
/// `hybrid_pub_bytes` is `Some`, falling back to classical X25519 (`suite: None`)
/// only when the recipient has not yet published a hybrid key.
pub fn wrap_for_recipient(
    plaintext_key: &[u8],
    classic_pub: &PublicKey,
    hybrid_pub_bytes: Option<&[u8]>,
    context: &str,
) -> Result<WrapOutput, CryptoError> {
    if let Some(hybrid_pub) = hybrid_pub_bytes {
        let (eph, ct, tag) = wrap_key_with_suite(
            HpkeSuite::HybridX25519MlKem768,
            plaintext_key,
            hybrid_pub,
            context,
        )?;
        return Ok(WrapOutput {
            ephemeral_public: eph,
            encrypted_key: ct,
            tag,
            suite: Some(HpkeSuite::HybridX25519MlKem768),
        });
    }
    let (eph, ct, tag) = wrap_key(plaintext_key, classic_pub, context)?;
    Ok(WrapOutput {
        ephemeral_public: eph,
        encrypted_key: ct,
        tag,
        suite: None,
    })
}

/// Unwrap an entry dispatching on the entry's `suite` hint and available
/// recipient keys. Never falls back from `Some(HybridX25519MlKem768)` to classic.
pub fn unwrap_for_recipient(
    suite_hint: Option<HpkeSuite>,
    ephemeral_public: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    classic_priv: &StaticSecret,
    hybrid_priv_seed: Option<&[u8]>,
    context: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    validate_suite_supported(suite_hint)?;
    match suite_hint {
        Some(HpkeSuite::HybridX25519MlKem768) => {
            let seed = hybrid_priv_seed.ok_or_else(|| {
                CryptoError::UnwrapFailed(
                    "hybrid wrap requires this device's post-quantum key".into(),
                )
            })?;
            unwrap_key_with_suite(
                HpkeSuite::HybridX25519MlKem768,
                ephemeral_public,
                ciphertext,
                tag,
                seed,
                context,
            )
        }
        Some(HpkeSuite::ClassicX25519) => {
            let priv_bytes = Zeroizing::new(classic_priv.to_bytes());
            unwrap_key_with_suite(
                HpkeSuite::ClassicX25519,
                ephemeral_public,
                ciphertext,
                tag,
                &*priv_bytes,
                context,
            )
        }
        None => unwrap_key(ephemeral_public, ciphertext, tag, classic_priv, context),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_unwrap_roundtrip() {
        let (priv_key, pub_key) = generate_x25519_keypair();
        let secret_data = b"root-key-32-bytes-of-randomness!!"; // 32 bytes

        let (eph_pub, ct, tag) =
            wrap_key(secret_data, &pub_key, "keywrap:test:vault:device").unwrap();
        let unwrapped =
            unwrap_key(&eph_pub, &ct, &tag, &priv_key, "keywrap:test:vault:device").unwrap();

        assert_eq!(unwrapped.as_slice(), secret_data);
    }

    #[test]
    fn wrong_private_key_fails() {
        let (_, pub_key) = generate_x25519_keypair();
        let (wrong_priv, _) = generate_x25519_keypair();

        let (eph_pub, ct, tag) = wrap_key(
            b"secret-key-material",
            &pub_key,
            "keywrap:test:vault:device",
        )
        .unwrap();
        assert!(
            unwrap_key(
                &eph_pub,
                &ct,
                &tag,
                &wrong_priv,
                "keywrap:test:vault:device"
            )
            .is_err()
        );
    }

    #[test]
    fn ephemeral_public_is_32_bytes() {
        // Wire-shape guard: the encapped key must serialize to exactly the
        // 32-byte X25519 public key, matching the on-disk format.
        let (_, pub_key) = generate_x25519_keypair();
        let (eph_pub, _ct, _tag) = wrap_key(b"any", &pub_key, "test").unwrap();
        assert_eq!(eph_pub.len(), 32);
    }

    #[test]
    fn tampered_ciphertext_fails() {
        // A-3/A-4 guards: HPKE authenticates the whole ciphertext + AAD; a
        // single-bit flip in ct must fail the tag check, not unwrap to garbage.
        let (priv_key, pub_key) = generate_x25519_keypair();
        let secret = b"thirty-two-byte-root-key-xxxxxxx";
        let (eph_pub, mut ct, tag) = wrap_key(secret, &pub_key, "test:tamper").unwrap();
        ct[0] ^= 0xff;
        assert!(unwrap_key(&eph_pub, &ct, &tag, &priv_key, "test:tamper").is_err());
    }

    /// P7: a wrap produced under one context must fail to unwrap under a
    /// different context — this is the transplant-rejection guarantee.
    #[test]
    fn context_mismatch_fails() {
        let (priv_key, pub_key) = generate_x25519_keypair();
        let secret = b"root-key-material";
        let (eph_pub, ct, tag) = wrap_key(secret, &pub_key, "keywrap:vault-a:device-1").unwrap();

        // Same key, different context: must fail.
        assert!(unwrap_key(&eph_pub, &ct, &tag, &priv_key, "keywrap:vault-a:device-2").is_err());

        // Different purpose, same bindings: must also fail.
        assert!(
            unwrap_key(
                &eph_pub,
                &ct,
                &tag,
                &priv_key,
                "identity-escrow:vault-a:device-1"
            )
            .is_err()
        );

        // Same context: must succeed.
        assert!(unwrap_key(&eph_pub, &ct, &tag, &priv_key, "keywrap:vault-a:device-1").is_ok());
    }

    #[test]
    fn hybrid_x25519_mlkem768_roundtrip_and_negative_checks() {
        let (priv_seed, pub_bytes) = generate_hybrid_keypair();
        assert_eq!(pub_bytes.len(), HYBRID_PUBLIC_KEY_LEN);

        let secret = b"post-quantum-hybrid-root-key-32b";
        let ctx = "keywrap:vault-pq:device-1:epoch-3";
        let (encapped, mut ct, tag) =
            wrap_key_with_suite(HpkeSuite::HybridX25519MlKem768, secret, &pub_bytes, ctx).unwrap();
        assert_eq!(encapped.len(), HYBRID_ENCAPPED_LEN);

        let unwrapped = unwrap_key_with_suite(
            HpkeSuite::HybridX25519MlKem768,
            &encapped,
            &ct,
            &tag,
            &*priv_seed,
            ctx,
        )
        .unwrap();
        assert_eq!(unwrapped.as_slice(), secret);

        // Context / info+aad mismatch must fail.
        assert!(
            unwrap_key_with_suite(
                HpkeSuite::HybridX25519MlKem768,
                &encapped,
                &ct,
                &tag,
                &*priv_seed,
                "keywrap:vault-pq:device-2:epoch-3",
            )
            .is_err()
        );

        // Wrong private key must fail.
        let (other_priv, _) = generate_hybrid_keypair();
        assert!(
            unwrap_key_with_suite(
                HpkeSuite::HybridX25519MlKem768,
                &encapped,
                &ct,
                &tag,
                &*other_priv,
                ctx,
            )
            .is_err()
        );

        // Cross-suite unwrap must fail.
        assert!(
            unwrap_key_with_suite(
                HpkeSuite::ClassicX25519,
                &encapped,
                &ct,
                &tag,
                &*priv_seed,
                ctx,
            )
            .is_err()
        );

        // Tampered ciphertext must fail.
        ct[0] ^= 0x01;
        assert!(
            unwrap_key_with_suite(
                HpkeSuite::HybridX25519MlKem768,
                &encapped,
                &ct,
                &tag,
                &*priv_seed,
                ctx,
            )
            .is_err()
        );
    }

    #[test]
    fn classic_suite_roundtrip_and_unknown_suite_rejected() {
        let (priv_key, pub_key) = generate_x25519_keypair();
        let priv_bytes = Zeroizing::new(priv_key.to_bytes());
        let (encapped, ct, tag) = wrap_key_with_suite(
            HpkeSuite::ClassicX25519,
            b"classic-suite-secret",
            pub_key.as_bytes(),
            "keywrap:v3:classic",
        )
        .unwrap();
        let pt = unwrap_key_with_suite(
            HpkeSuite::ClassicX25519,
            &encapped,
            &ct,
            &tag,
            &*priv_bytes,
            "keywrap:v3:classic",
        )
        .unwrap();
        assert_eq!(pt.as_slice(), b"classic-suite-secret");
        assert!(HpkeSuite::from_id(0x9999).is_err());

        // Truncated or oversized hybrid public key must fail closed.
        assert!(
            wrap_key_with_suite(
                HpkeSuite::HybridX25519MlKem768,
                b"secret",
                &[0u8; 32],
                "keywrap:bad-pk",
            )
            .is_err()
        );
    }

    #[test]
    fn wrap_for_recipient_and_unwrap_never_falls_back_from_hybrid_to_classic() {
        let (classic_sk, classic_pk) = generate_x25519_keypair();
        let (hybrid_seed, hybrid_pk) = generate_hybrid_keypair();
        let secret = b"root-key-32-bytes-of-randomness!!";

        let out =
            wrap_for_recipient(secret, &classic_pk, Some(&hybrid_pk), "root-key-keywrap").unwrap();
        assert_eq!(out.suite, Some(HpkeSuite::HybridX25519MlKem768));
        assert_eq!(out.ephemeral_public.len(), HYBRID_ENCAPPED_LEN);

        // Unwrapping with hybrid seed succeeds.
        let pt = unwrap_for_recipient(
            out.suite,
            &out.ephemeral_public,
            &out.encrypted_key,
            &out.tag,
            &classic_sk,
            Some(&*hybrid_seed),
            "root-key-keywrap",
        )
        .unwrap();
        assert_eq!(pt.as_slice(), secret);

        // Removing the hybrid private key must NOT fall back to classic.
        assert!(
            unwrap_for_recipient(
                out.suite,
                &out.ephemeral_public,
                &out.encrypted_key,
                &out.tag,
                &classic_sk,
                None,
                "root-key-keywrap",
            )
            .is_err()
        );

        // Classic wrap presented with Some(Hybrid) hint must fail without classic fallback.
        let classic_out =
            wrap_for_recipient(secret, &classic_pk, None, "root-key-keywrap").unwrap();
        assert_eq!(classic_out.suite, None);
        assert!(
            unwrap_for_recipient(
                Some(HpkeSuite::HybridX25519MlKem768),
                &classic_out.ephemeral_public,
                &classic_out.encrypted_key,
                &classic_out.tag,
                &classic_sk,
                Some(&*hybrid_seed),
                "root-key-keywrap",
            )
            .is_err()
        );

        // Classic wrap with None hint opens via classic key even when hybrid seed exists.
        let classic_pt = unwrap_for_recipient(
            classic_out.suite,
            &classic_out.ephemeral_public,
            &classic_out.encrypted_key,
            &classic_out.tag,
            &classic_sk,
            Some(&*hybrid_seed),
            "root-key-keywrap",
        )
        .unwrap();
        assert_eq!(classic_pt.as_slice(), secret);
    }

    #[test]
    fn build_hpke_info_binds_recipient_hybrid_pubkey() {
        let (_, pk_a) = generate_hybrid_keypair();
        let (_, pk_b) = generate_hybrid_keypair();
        let info_a = build_hpke_info(HpkeSuite::HybridX25519MlKem768, "ctx", Some(&pk_a));
        let info_b = build_hpke_info(HpkeSuite::HybridX25519MlKem768, "ctx", Some(&pk_b));
        assert_ne!(info_a, info_b);
    }

    #[test]
    fn suite_0x0002_pinned_known_answer_vector() {
        let ikm = [0x42u8; 32];
        let (seed, pk) = derive_hybrid_keypair_from_ikm(&ikm);
        let pinned_seed = "8cf96b4478c56b4120f48ca587848d4d569e18078c97ee78323af459139e805b";
        let pinned_pk = concat!(
            "4f1b7939048eab14605d9cb78c79a0a499b93a27c470db2fd7909ff5aacae07c",
            "b6162c4ed368c5634aa6a168b8d471268e011a6a146e0a201c6e38830a525a57",
            "65c2d7c7a3e1c81b79c23ddd9496c1e7aa04f0a32bea6f044616c02871f68878",
            "1304a2a1b604719853a0a632b8ec1e622165c1f475094086c019410fc6969881",
            "c28bf4671587175a72215c26b0698a8ad4d025e4a15b46f88564d5ce9fa68b9a",
            "a17c12fcc2f9dc6f40083d6566abc43101f5db730d9c8d7254a10f604426417c",
            "12bc5e2cdb1d2680923241c03725722c0599533ab0905b68aeebcf34b50beb72",
            "b0033a3252933f7f625ba84009ea9708b04384339018f8c0a3ab1aca0ab1b4b6",
            "c59891f16ed830955dfa58eee250e6696463608e48859457786da8c81c7a233f",
            "f5c840e68417fb291725b061352b45465cb7a8e13f07280e44cb27d63047304c",
            "2f6e110eece8184efa5acf2cab4d83aa06304d22a58b030a84074903a0d9b18d",
            "112b095040ca2072c69223f47b3316a8a457c6a1a11ca327ec9734a7580e8483",
            "ee2b4e40c11c7bc14c2a24cd809a26768198e0e109c312c56dac9349349af831",
            "0ad32c8724e422a3b5747794248cc2732f5752080348ed295de627574a8a542c",
            "1463d574acb9946c76258bf83ccdd266a57a705d43b15094d72f2a800fabb3c9",
            "1b916c63605c207123b76a8554264dd5b1ba43b4b846570af7c3bd7601cdb001",
            "a257ab4baeb024e81a4440086b1186230975a49deb7c14112820733c8aa0bf18",
            "7257e12a1568788929250cf7aa4b2092455ed41d45582a70e4775daca02d3a2c",
            "d42c76c2a9313b58be541727eb87090e98c3201c1a540b260491a4a5c932c7eb",
            "3c63d81d9bfc55db239a77576690410bb81964522761168b6c44689f7bcc9d07",
            "b743a09bbc98c86b2ecc5ef506306a694e9abb3ff65959f5a02c7c13a4f7b68a",
            "abfb91e47c6c754121bdc1ac7f436fb875c9bb013e6adc03d261351dfb2486f7",
            "180caacfb09274e7fb14dea8c2df912e206b203a080bd9f2c7fc493dfaf47ff3",
            "b3839adc905b730aa6d1cd1536a876b2749a24c36958923839507d1cabf8144d",
            "2b9b0247d1423d92b08ae3a0e863bb565064597b8d728485b5e47d722c974bc4",
            "95a6168d828296e797987029a2dbab92e1c066e384a3f33c2ad8031b24e504f9",
            "a335bd253f2ad75acbb56d97f272cb15459392bde4faa721a15246fb405f270e",
            "661181b6ec25bab407a52202a8362b303724a6959f503724c18407b78398a34b",
            "c39eb3b581b9a69577341ff2b6620251e5f70cee5ac58afb2cbe049ebfd376a4",
            "5a71f9b89045bbb630ac11aba06a219263b07b82c634959a467a43301c8ca00e",
            "deda705db93e9597c198813dc4a82d97f07b15b6cb3f5033dc1a4622849b79b7",
            "1267d779fd0378ab2a3dc2e52c197bbad87874a6d5bd365cbe1ea802f5b8080d",
            "94904ab46aa1b47fe2810b0348af5d3251650724c698799d7965298a7599031d",
            "49b78c5ad42966f98061748c7e7abcb66663c47a5c53b2333b0cb44c316c5c0b",
            "82d812c264db9cf0c0cf8567a2e9056d97dc66b7706e35e29e8dc25a95547e13",
            "39ab2920b48c960da79a9d625a7e5df80edeb55a6d524c6040c7a132864f6962",
            "3af0ebdad0012691440e420c8ff65565f5dd28d96c37476a38e77ff82ede6c3c",
            "9ebf3055d64099c05150672547c272813af841b768f356d18a9641d70399bf7a"
        );
        let pinned_enc = concat!(
            "fc8b9061f09c335ee88d3894b67b13632f2a8c6c459980d3e9350c99728fab96",
            "1f927c3455e8f2a106673bb22e2e9898bc056cf79320c026b8f1cbd9a6b961a3",
            "bc5c76d6ade57c8ab33e285f3f90b7d2931bca9b878c1ee79ec5e8df23fde4a4",
            "fbf9277bf816fc4ee9ed8f5a0a5825bbd01b1be2da8094fd80b5f0dba9c65f2f",
            "ca811934c2a786caa295e2d2284af19b10807507ba9eb63cfc57833e30ec0b48",
            "989cf409700c1f762fdccf27e390ebe1cd1adfa45cceba43df39684d8f3b1bab",
            "38967e3538bbdbd61651ec6b4caa4d0a803b2a5c54787fd80b66936bfa546262",
            "aab4c18bb8e4bef311e9b1bf24ee6274c24a2edfaa8a10d5d2e5c134649a3cd9",
            "ab075f58d513d242fc80475c579e74960b0215999ebf0162f7be97bfaf847e94",
            "9fa47d493f435bdc46af4b28838a93abc6a03ab0258553d780cc926635df5a22",
            "313ad681c9d1e6d54b4856a0ceebd3af47bfaaaf167698b7fee3ec81f570cf45",
            "750180bdb4f25af0379c7b0d59943df3c96061c5b1a8a0f764dcd0f853311341",
            "49cda1ae2a4e3951e87377d85f1a079c4b9ed82f72ca9cdf990cd04dfc39578f",
            "43123135d11f1dc9994c9ba21709105673331c73432cbf93ee60fb0b231a1d9c",
            "17c3a94e555c3ce7d4835a4d1cc5055e6e88addb1ab24c5f5d3f3037ae4aac04",
            "42efc4afe7f8a27475f0d47e398f076a38a9d3cf0c05ff001dabba90a3ca586b",
            "2088109e7d9c0d65ef0cea5940ec1246c10bca186c681cca8f3f2db95748ee4f",
            "49504427df0ea23b8fd25e30a693ef4ac6f0077c4ce1ce6882879ed7c7091b3d",
            "22c7c1a5435fe1a66abd73fa811da49432e9cf1049f9d437911faebf626f5eb3",
            "f5b26e1be710bc94c61ea3934bafbc1b9fba1c522d59ba32ce2ea344bae41e13",
            "897ffb22e10f314a35cebd84273ecaac7d75567363d9ebabefdc5f6b46fff8c5",
            "6b0383f109df52875c6422226423070a6b984c54b5f0efd86544afb6c5b4028b",
            "108fbc2ead02b86c3b4d66cb342a43036f21854a7909a0a6fe18817e19bba9f8",
            "56062af85b6e8288f29405318c0dff90b258c06c131ef255edbdc8ded0c882b2",
            "f7c3c57c9b941002a47ac481347a105c1e9c7ac8ce42cf2ad45e9f6dd8475c38",
            "2ddb207b96321ca155bc2bb5e303c9fb60d9918ffbdc24101d3608b83e8fd98c",
            "41ffba06120e68ab7f854a586ffb2aa75b06839eb568d232e6e64290982b70f2",
            "ae6669033dc05b29331930c14f91888e52e045ec1f1b9de69ccef39107c8aea1",
            "b614e1f6479909e6ac03238598e10ab650b1697e026eb5206238f7f7e16f8b50",
            "26ad1f071a95e3f776d2c17340c8eaa02814355e6628ba5de65107f4734a111c",
            "62d60f38f3228959c38c1523d5c540d9e088923ef3e4315b79728de1da8530ee",
            "4d5f90bca73367a0ea040c1a9fa9769cf8dd1a73c25583d28080567fc24d6b3c",
            "b0756d0eec973b94cb21838f849a3d68d9878ff2b9ebb1265d94a94d6a7cd13f",
            "6913095de60d980fe35d29a41cd08501a1a5079889a89e2d034b9de756ac569a",
            "011c0d26d76c693142f6beeac850567b38dcefc1115383b5a5151ab9755d676b"
        );
        let pinned_ct = "5a888335e4e9fba152e37bf07931e44de9e6fbeb22524082baaf9ef45a4e6eb9";
        let pinned_tag = "8d51c5bb0ebd9caea5fda1080eb50470";

        assert_eq!(hex::encode(*seed), pinned_seed);
        assert_eq!(hex::encode(&pk), pinned_pk);
        assert_eq!(
            hex::encode(hybrid_public_from_seed(&seed).unwrap()),
            pinned_pk
        );

        let enc = hex::decode(pinned_enc).unwrap();
        let ct = hex::decode(pinned_ct).unwrap();
        let tag: [u8; 16] = hex::decode(pinned_tag).unwrap().try_into().unwrap();
        let pt = unwrap_key_with_suite(
            HpkeSuite::HybridX25519MlKem768,
            &enc,
            &ct,
            &tag,
            &*seed,
            "kat:suite:0x0002",
        )
        .unwrap();
        assert_eq!(pt.as_slice(), b"baluard-pq1-suite-0x0002-kat-key");
    }
}
