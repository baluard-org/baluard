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

/// Whether this build understands hybrid (X-Wing) wraps. PQ-0 builds leave
/// this false so a hybrid entry fails as an update-needed error at parse
/// time instead of a KEM-length error deep in unwrap (ADR 0117 PQ-0).
pub const HYBRID_WRAPS_SUPPORTED: bool = false;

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
/// suite ID, and caller context so wraps cannot cross suites, versions, or purposes.
fn build_hpke_info(suite: HpkeSuite, context: &str) -> Vec<u8> {
    let domain = b"baluard-hpke-wrap-v3";
    let ctx_bytes = context.as_bytes();
    let mut info = Vec::with_capacity(domain.len() + 1 + 2 + 8 + ctx_bytes.len());
    info.extend_from_slice(domain);
    info.push(HPKE_WRAP_FORMAT_VERSION);
    info.extend_from_slice(&suite.id().to_le_bytes());
    info.extend_from_slice(&(ctx_bytes.len() as u64).to_le_bytes());
    info.extend_from_slice(ctx_bytes);
    info
}

/// Result of HPKE key wrapping: (ephemeral_public_key, encrypted_key, auth_tag).
pub type WrapResult = Result<(Vec<u8>, Vec<u8>, [u8; 16]), CryptoError>;

/// Generate a new hybrid X25519MLKEM768 (X-Wing) keypair: `(private_seed, public_key_bytes)`.
pub fn generate_hybrid_keypair() -> (Zeroizing<[u8; HYBRID_PRIVATE_KEY_LEN]>, Vec<u8>) {
    let (sk, pk) = <XWingRejectNonContrib as hpke::kem::Kem>::gen_keypair();
    let mut seed = Zeroizing::new([0u8; HYBRID_PRIVATE_KEY_LEN]);
    sk.write_exact(&mut *seed);
    (seed, pk.to_bytes().to_vec())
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
    let info = build_hpke_info(suite, context);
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
    let info = build_hpke_info(suite, context);
    let aad = format!("baluard-keywrap/{context}");

    let mut ct_with_tag = Zeroizing::new(Vec::with_capacity(ciphertext.len() + GCM_TAG_LEN));
    ct_with_tag.extend_from_slice(ciphertext);
    ct_with_tag.extend_from_slice(tag);

    let plaintext = match suite {
        HpkeSuite::ClassicX25519 => {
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
}
