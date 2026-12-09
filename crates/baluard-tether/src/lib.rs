//! Browser tether protocol primitives (ADR 0114, pairing note revision 3).
//!
//! The crate hosts the three pieces the certified pairing design names as
//! implementation gates: the XN handshake harness ([`handshake`]), the
//! strict-CBOR QR payload codec ([`qr`]), and the shared byte-level
//! parameter builders ([`params`]). On top of those sit the pure
//! ceremony state machines ([`ceremony`]), the signed pairing frames
//! ([`frames`]), the 40-bit SAS ([`sas`]), the identity and id newtypes
//! ([`keys`]), and the NK session helpers ([`session`]).
//!
//! Session frames run ChaCha20-Poly1305, the recorded exception to the
//! repo's AES-256-GCM invariant, fixed by ADR 0114 decision 3.

pub mod cbor;
pub mod ceremony;
pub mod frames;
pub mod handshake;
pub mod keys;
pub mod params;
pub mod qr;
pub mod sas;
pub mod session;

pub use ceremony::{ExtensionPins, PhonePin, SasPrompt};
pub use keys::{PairingError, TetherIdentityKey, TetherPairingSecret};
pub use qr::{MAX_QR_BYTES, MAX_RELAY_URL, QrError, QrPayload};

use rand_core_06::{OsRng, RngCore};

/// 128 bits of client-side randomness for the ceremony ids the phone
/// mints and the rid/secret the extension generates.
pub(crate) fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// The X25519 public half of a Noise static, matching snow's clamping.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}
