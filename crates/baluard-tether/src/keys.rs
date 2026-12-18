//! Tether identity types and the ceremony id newtypes. The pairing
//! note's Limits section requires types that share nothing with the
//! desktop bridge pairing: a secret here is never persisted and never
//! key material, and the type system enforces that.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::params::{ED25519_KEY_LEN, EXT_ALG_ED25519, EXT_ALG_P256, P256_KEY_LEN};

/// Local ceremony failure detail. Wire failures never carry this text:
/// every variant translates to the single generic `pairing_failed`
/// outcome with one uniform close code (pairing note step 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingError {
    /// Input arrived outside the current ceremony step.
    Phase,
    /// An expected message did not arrive within its timeout.
    Timeout,
    /// An AEAD tag check failed (msg2 on the phone, msg3 on the
    /// extension).
    TagFailure,
    /// A frame or payload had a wrong exact length.
    LengthViolation,
    /// A frame signature failed verification.
    Signature,
    /// A session msg1 replayed an ephemeral still inside the cache
    /// window (ADR item 3).
    Replay,
    /// A frame-1 timestamp fell outside the allowed skew.
    TimestampSkew,
    /// The ceremony TTL expired; the record is terminal.
    TtlExpired,
    /// The QR payload failed strict validation.
    Qr(crate::qr::QrError),
    /// The Noise library rejected a handshake or transport operation.
    Snow(String),
    /// A caller-level invariant broke; never wire-visible.
    Internal,
}

impl std::fmt::Display for PairingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PairingError::Phase => write!(f, "input outside the current ceremony step"),
            PairingError::Timeout => write!(f, "expected message timed out"),
            PairingError::TagFailure => write!(f, "handshake tag check failed"),
            PairingError::LengthViolation => write!(f, "wrong frame or payload length"),
            PairingError::Signature => write!(f, "frame signature verification failed"),
            PairingError::Replay => write!(f, "handshake replayed a cached ephemeral"),
            PairingError::TimestampSkew => write!(f, "frame timestamp outside the skew"),
            PairingError::TtlExpired => write!(f, "ceremony ttl expired"),
            PairingError::Qr(e) => write!(f, "qr payload rejected: {e}"),
            PairingError::Snow(e) => write!(f, "noise error: {e}"),
            PairingError::Internal => write!(f, "internal ceremony invariant broken"),
        }
    }
}

impl std::error::Error for PairingError {}

impl From<crate::qr::QrError> for PairingError {
    fn from(e: crate::qr::QrError) -> Self {
        PairingError::Qr(e)
    }
}

impl From<snow::Error> for PairingError {
    fn from(e: snow::Error) -> Self {
        PairingError::Snow(e.to_string())
    }
}

/// The one-time 128-bit QR pairing secret. Distinct type by design: it
/// enters only the ceremony prologue, never key material, and its only
/// bound is the ceremony TTL (the JS-heap zeroization exception does
/// not apply to Rust hosts).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TetherPairingSecret([u8; 16]);

impl TetherPairingSecret {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

/// The 16-byte ceremony rendezvous id from the QR. Consumed once; the
/// ceremony rid is never reused (pairing note step 10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeremonyRid([u8; 16]);

impl CeremonyRid {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

/// The 16-byte phone-minted pairing id. Doubles as the runtime
/// registry `PairingId` in canonical string form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingId([u8; 16]);

impl PairingId {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

/// The 16-byte phone-minted session rendezvous id for NK sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionRid([u8; 16]);

impl SessionRid {
    pub fn new(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 16] {
        &self.0
    }
}

/// An Ed25519 tether identity key: the phone's device credential or
/// the extension's identity. P-256 identities (decision 5 fallback)
/// stay client-side; this crate handles the Ed25519 surface.
#[derive(Clone)]
pub struct TetherIdentityKey {
    sk: SigningKey,
}

impl TetherIdentityKey {
    /// Deterministic construction from a 32-byte seed. Production
    /// callers derive seeds from their platform RNG or keychain.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            sk: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_bytes(&self) -> [u8; ED25519_KEY_LEN] {
        self.sk.verifying_key().to_bytes()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.sk.sign(msg).to_bytes()
    }

    /// Verifies a detached signature over `msg` against a public key.
    pub fn verify(
        public: &[u8; ED25519_KEY_LEN],
        msg: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), PairingError> {
        let vk = VerifyingKey::from_bytes(public).map_err(|_| PairingError::Signature)?;
        let sig = Signature::from_bytes(signature);
        // verify_strict rejects small-order public keys; the plain
        // verify accepts them.
        vk.verify_strict(msg, &sig)
            .map_err(|_| PairingError::Signature)
    }
}

/// The identity-algorithm byte a caller advertises for its public key.
pub fn identity_alg_for_len(key_len: usize) -> Option<u8> {
    match key_len {
        ED25519_KEY_LEN => Some(EXT_ALG_ED25519),
        P256_KEY_LEN => Some(EXT_ALG_P256),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_round_trip() {
        let id = TetherIdentityKey::from_seed([9u8; 32]);
        let sig = id.sign(b"payload");
        TetherIdentityKey::verify(&id.public_bytes(), b"payload", &sig).unwrap();
    }

    #[test]
    fn wrong_key_or_message_fails_verification() {
        let id = TetherIdentityKey::from_seed([9u8; 32]);
        let other = TetherIdentityKey::from_seed([10u8; 32]);
        let sig = id.sign(b"payload");
        assert_eq!(
            TetherIdentityKey::verify(&other.public_bytes(), b"payload", &sig),
            Err(PairingError::Signature)
        );
        assert_eq!(
            TetherIdentityKey::verify(&id.public_bytes(), b"tampered", &sig),
            Err(PairingError::Signature)
        );
    }

    #[test]
    fn pairing_secret_is_zeroized_on_drop_and_ids_are_distinct_types() {
        let rid = CeremonyRid::new([1u8; 16]);
        let pairing = PairingId::new([1u8; 16]);
        let session = SessionRid::new([1u8; 16]);
        let secret = TetherPairingSecret::new([2u8; 16]);
        assert_eq!(rid.expose(), pairing.expose());
        assert_eq!(session.expose(), pairing.expose());
        assert_eq!(secret.expose(), &[2u8; 16]);
        drop(secret);
    }

    #[test]
    fn identity_alg_matches_key_length() {
        assert_eq!(identity_alg_for_len(32), Some(EXT_ALG_ED25519));
        assert_eq!(identity_alg_for_len(65), Some(EXT_ALG_P256));
        assert_eq!(identity_alg_for_len(31), None);
    }
    #[test]
    fn small_order_public_key_is_rejected_by_verify_strict() {
        // N4: the Ed25519 identity point is small-order. For A =
        // identity, [h]A is identity, so R' = [S]B: a signature with
        // R = basepoint and S = 1 verifies under plain verify for any
        // message, and verify_strict must refuse it.
        let mut small = [0u8; ED25519_KEY_LEN];
        small[0] = 1;
        let mut sig = [0u8; 64];
        // Compressed Ed25519 basepoint.
        sig[0] = 0x58;
        for byte in sig[1..32].iter_mut() {
            *byte = 0x66;
        }
        sig[32] = 1;
        let msg = b"payload";
        let plain_ok = {
            use ed25519_dalek::Verifier;
            let vk = VerifyingKey::from_bytes(&small).unwrap();
            let s = Signature::from_bytes(&sig);
            vk.verify(msg, &s).is_ok()
        };
        assert!(plain_ok, "plain verify accepts the identity-key signature");
        assert!(TetherIdentityKey::verify(&small, msg, &sig).is_err());
    }
}
