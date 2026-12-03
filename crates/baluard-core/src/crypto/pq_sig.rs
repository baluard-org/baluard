//! ML-DSA (FIPS 204) signing for ADR 0117 Wave PQ-2.
//!
//! ML-DSA-65 signs commits and roster records; ML-DSA-87 signs the
//! long-lived updater anchor sidecar. Keys are stored and transported as
//! the 32-byte FIPS 204 seed (`skSeed`); everything else derives from it
//! deterministically, mirroring the PQ-1 hybrid seed storage pattern.
//! slh-dsa remains the ADR's conservative fallback candidate, but it has
//! no stable release yet, so the anchor runs ML-DSA-87.

use ml_dsa::{Keypair as MlKeypair, Verifier as MlVerifier};
use zeroize::Zeroizing;

use crate::error::CryptoError;

/// Algorithm byte carried inside signed roster/enrollment records.
pub const PQ_SIG_ALGO_ED25519: u8 = 0;
pub const PQ_SIG_ALGO_MLDSA65: u8 = 1;
pub const PQ_SIG_ALGO_MLDSA87: u8 = 2;

/// Domain separator prefixed to every ML-DSA message. FIPS 204's context
/// field stays unused so the separation lands inside the signed bytes.
pub const PQ_SIG_DOMAIN: &[u8] = b"baluard-pqsig-v1";

pub const MLDSA65_SEED_LEN: usize = 32;
pub const MLDSA65_VK_LEN: usize = 1952;
pub const MLDSA65_SIG_LEN: usize = 3309;
pub const MLDSA87_SEED_LEN: usize = 32;
pub const MLDSA87_VK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;

fn domain_msg(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(PQ_SIG_DOMAIN.len() + msg.len());
    m.extend_from_slice(PQ_SIG_DOMAIN);
    m.extend_from_slice(msg);
    m
}

fn random_seed() -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|_| CryptoError::HpkeFailed("os entropy".into()))?;
    Ok(Zeroizing::new(seed))
}

pub fn generate_mldsa65_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; MLDSA65_VK_LEN]), CryptoError>
{
    let seed = random_seed()?;
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
    let mut vk = [0u8; MLDSA65_VK_LEN];
    vk.copy_from_slice(MlKeypair::verifying_key(&sk).encode().as_slice());
    Ok((seed, vk))
}

pub fn generate_mldsa87_keypair() -> Result<(Zeroizing<[u8; 32]>, [u8; MLDSA87_VK_LEN]), CryptoError>
{
    let seed = random_seed()?;
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&(*seed).into());
    let mut vk = [0u8; MLDSA87_VK_LEN];
    vk.copy_from_slice(MlKeypair::verifying_key(&sk).encode().as_slice());
    Ok((seed, vk))
}

/// Derive the ML-DSA-65 verifying key from a stored seed.
pub fn mldsa65_vk_from_seed(
    seed: &[u8; MLDSA65_SEED_LEN],
) -> Result<[u8; MLDSA65_VK_LEN], CryptoError> {
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
    let mut vk = [0u8; MLDSA65_VK_LEN];
    vk.copy_from_slice(MlKeypair::verifying_key(&sk).encode().as_slice());
    Ok(vk)
}

pub fn mldsa65_sign(
    seed: &[u8; MLDSA65_SEED_LEN],
    msg: &[u8],
) -> Result<[u8; MLDSA65_SIG_LEN], CryptoError> {
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*seed).into());
    let sig = ml_dsa::Signer::sign(&sk, &domain_msg(msg));
    let mut out = [0u8; MLDSA65_SIG_LEN];
    out.copy_from_slice(sig.encode().as_slice());
    Ok(out)
}

pub fn mldsa65_verify(
    vk: &[u8; MLDSA65_VK_LEN],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let enc =
        ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(vk.as_slice()).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: MLDSA65_VK_LEN,
                actual: vk.len(),
            }
        })?;
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&enc);
    let decoded = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(sig)
        .map_err(|_| CryptoError::SignatureInvalid)?;
    MlVerifier::verify(&key, &domain_msg(msg), &decoded).map_err(|_| CryptoError::SignatureInvalid)
}

pub fn mldsa87_sign(
    seed: &[u8; MLDSA87_SEED_LEN],
    msg: &[u8],
) -> Result<[u8; MLDSA87_SIG_LEN], CryptoError> {
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&(*seed).into());
    let sig = ml_dsa::Signer::sign(&sk, &domain_msg(msg));
    let mut out = [0u8; MLDSA87_SIG_LEN];
    out.copy_from_slice(sig.encode().as_slice());
    Ok(out)
}

pub fn mldsa87_verify(
    vk: &[u8; MLDSA87_VK_LEN],
    msg: &[u8],
    sig: &[u8],
) -> Result<(), CryptoError> {
    let enc =
        ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa87>::try_from(vk.as_slice()).map_err(|_| {
            CryptoError::InvalidKeyLength {
                expected: MLDSA87_VK_LEN,
                actual: vk.len(),
            }
        })?;
    let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&enc);
    let decoded = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(sig)
        .map_err(|_| CryptoError::SignatureInvalid)?;
    MlVerifier::verify(&key, &domain_msg(msg), &decoded).map_err(|_| CryptoError::SignatureInvalid)
}

/// The updater anchor's detached sidecar format (ADR 0117 PQ-2):
/// line 1 `untrusted comment: ...`, line 2 hex-encoded ML-DSA-87 signature
/// over the SHA256SUMS bytes. Kept minisign-independent: minisign is
/// Ed25519-bound and cannot carry PQ signatures.
pub const PQSIDESCAR_COMMENT: &str = "untrusted comment: Baluard PQ anchor signature";

/// The bytes the updater anchor signs: the release tag together with the
/// sums. Asset names are unversioned, so the tag inside the signed bytes
/// is what stops an old release's sums-plus-sidecar pair from replaying
/// as a newer one (review round, 0.14.0).
pub fn updater_anchor_message(tag: &str, sums: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(sums.len() + tag.len() + 24);
    msg.extend_from_slice(b"baluard-updater-v1\n");
    msg.extend_from_slice(tag.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(sums);
    msg
}

/// Encode a detached sidecar (comment line + hex signature).
pub fn encode_sidecar(sig: &[u8; MLDSA87_SIG_LEN]) -> String {
    format!("{PQSIDESCAR_COMMENT}\n{}\n", hex::encode(sig))
}

/// Decode and verify a detached sidecar against `msg` under `vk`.
/// Returns an error when the file is malformed or the signature fails.
pub fn verify_sidecar(
    vk: &[u8; MLDSA87_VK_LEN],
    msg: &[u8],
    sidecar: &str,
) -> Result<(), CryptoError> {
    let mut lines = sidecar.lines();
    let Some(comment) = lines.next() else {
        return Err(CryptoError::SignatureInvalid);
    };
    if !comment.starts_with("untrusted comment:") {
        return Err(CryptoError::SignatureInvalid);
    }
    let Some(hex_sig) = lines.next().map(str::trim) else {
        return Err(CryptoError::SignatureInvalid);
    };
    let mut sig = [0u8; MLDSA87_SIG_LEN];
    let bytes = hex::decode(hex_sig).map_err(|_| CryptoError::SignatureInvalid)?;
    if bytes.len() != MLDSA87_SIG_LEN {
        return Err(CryptoError::InvalidKeyLength {
            expected: MLDSA87_SIG_LEN,
            actual: bytes.len(),
        });
    }
    sig.copy_from_slice(&bytes);
    mldsa87_verify(vk, msg, &sig)
}

#[cfg(test)]
mod tests {
    /// One-off: prints a fresh anchor keypair as env lines (never run in CI
    /// gates; invoked manually during the PQ-2 wave to mint the anchor).
    #[test]
    #[ignore]
    fn zz_mint_anchor_keypair() {
        let (seed, vk) = generate_mldsa87_keypair().unwrap();
        println!("PQSEED={}", hex::encode(seed.as_slice()));
        println!("PQVK={}", hex::encode(vk));
    }

    use super::*;

    // KAT pins are SHA-256 digests of the ml-dsa 0.1.2 outputs for the fixed
    // seed 0x42*32 and message b"baluard-kat"; any primitive output change is a
    // reviewed event, never a silent one (same rule as the PQ-1 suite vectors).
    const KAT65_VK_SHA: &str = "2f40048b7202cf1d33e0af88f0695e076d00fea5be3d201d667021afe09c23c1";
    const KAT65_SIG_SHA: &str = "4e95a570c51dfc06c5817b83bf16c22589468a51e44f9abeff9a3dded716dd7d";
    const KAT87_VK_SHA: &str = "45a9a541defc3959ee916f5fa0a692dd5fb2141256e8ae59d700cf1fea16aafa";
    const KAT87_SIG_SHA: &str = "4e9f409aa7a6b8724c669c392541e75b03441d401e1d0fa937d4f68808702b7f";

    /// KAT: the deterministic seed and message must produce the pinned
    /// public key and signature. Any output change from the primitive is a
    /// reviewed event, never a silent one (same rule as the PQ-1 suite
    /// vectors).
    #[test]
    fn mldsa65_deterministic_kat() {
        let seed = [0x42u8; 32];
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed.into());
        let mut vk = [0u8; MLDSA65_VK_LEN];
        vk.copy_from_slice(MlKeypair::verifying_key(&sk).encode().as_slice());
        let sig = mldsa65_sign(&seed, b"baluard-kat").unwrap();
        mldsa65_verify(&vk, b"baluard-kat", &sig).unwrap();
        use sha2::Digest;
        assert_eq!(hex::encode(sha2::Sha256::digest(vk)), KAT65_VK_SHA);
        assert_eq!(hex::encode(sha2::Sha256::digest(sig)), KAT65_SIG_SHA);
    }

    #[test]
    fn mldsa87_deterministic_kat() {
        let seed = [0x42u8; 32];
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed.into());
        let mut vk = [0u8; MLDSA87_VK_LEN];
        vk.copy_from_slice(MlKeypair::verifying_key(&sk).encode().as_slice());
        let sig = mldsa87_sign(&seed, b"baluard-kat").unwrap();
        mldsa87_verify(&vk, b"baluard-kat", &sig).unwrap();
        use sha2::Digest;
        assert_eq!(hex::encode(sha2::Sha256::digest(vk)), KAT87_VK_SHA);
        assert_eq!(hex::encode(sha2::Sha256::digest(sig)), KAT87_SIG_SHA);
    }

    #[test]
    fn sidecar_roundtrip_and_refusals() {
        let (seed, vk) = generate_mldsa87_keypair().unwrap();
        let msg = b"SHA256SUMS bytes";
        let sig = mldsa87_sign(&seed, msg).unwrap();
        let sidecar = encode_sidecar(&sig);
        verify_sidecar(&vk, msg, &sidecar).unwrap();
        // Tampered message / key / signature refuse.
        assert!(verify_sidecar(&vk, b"other bytes", &sidecar).is_err());
        let (_, vk2) = generate_mldsa87_keypair().unwrap();
        assert!(verify_sidecar(&vk2, msg, &sidecar).is_err());
        let mut lines: Vec<String> = sidecar.lines().map(String::from).collect();
        let hex_sig = lines.pop().unwrap();
        let mut flipped = hex_sig.into_bytes();
        flipped[0] ^= 0x1;
        lines.push(String::from_utf8(flipped).unwrap());
        assert!(verify_sidecar(&vk, msg, &lines.join("\n")).is_err());
        // Malformed shapes refuse: missing comment, missing signature line.
        assert!(verify_sidecar(&vk, msg, &sig_hex_only(&sig)).is_err());
        assert!(verify_sidecar(&vk, msg, "untrusted comment: x\n").is_err());
    }

    fn sig_hex_only(sig: &[u8; MLDSA87_SIG_LEN]) -> String {
        hex::encode(sig)
    }

    #[test]
    fn tampered_message_and_wrong_key_refuse() {
        let (seed, vk) = generate_mldsa65_keypair().unwrap();
        let sig = mldsa65_sign(&seed, b"hello").unwrap();
        assert!(mldsa65_verify(&vk, b"hellO", &sig).is_err());
        let (_, other) = generate_mldsa65_keypair().unwrap();
        assert!(mldsa65_verify(&other, b"hello", &sig).is_err());
        let mut flipped = sig;
        flipped[0] ^= 0xff;
        assert!(mldsa65_verify(&vk, b"hello", &flipped).is_err());
        // Wrong-length signature must be a clean refusal, not a panic.
        assert!(mldsa65_verify(&vk, b"hello", &sig[..sig.len() - 1]).is_err());
    }
}
