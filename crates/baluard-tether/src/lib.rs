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
pub mod counters;
pub mod frames;
pub mod handshake;
pub mod keys;
pub mod params;
pub mod qr;
pub mod request;
pub mod sas;
pub mod session;

pub use ceremony::{ExtensionPins, PhonePin, PinState, SasPrompt};
pub use keys::{CeremonyRid, PairingId, SessionRid};
pub use keys::{PairingError, TetherIdentityKey, TetherPairingSecret};
pub use qr::{MAX_QR_BYTES, MAX_RELAY_URL, QrError, QrPayload};
pub use session::{PhoneSession, ReplayCache, session_initiator};

use rand_core_06::{OsRng, RngCore};

/// 128 bits of client-side randomness for the ceremony ids the phone
/// mints and the rid/secret the extension generates.
pub(crate) fn random16() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Client-side randomness for shells: per-pairing Noise statics and
/// identity seeds. Errors only on OS entropy failure.
pub fn random_bytes(len: usize) -> Result<Vec<u8>, PairingError> {
    let mut bytes = vec![0u8; len];
    OsRng.fill_bytes(&mut bytes);
    Ok(bytes)
}

// On wasm32 every random draw in this crate and in snow routes through
// the custom backend below, which lands on the `bw_random_fill` env
// import the extension loader backs with Web Crypto. No wasm-bindgen
// runtime is linked (ADR 0118's raw-cdylib posture).
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn bw_random_fill(ptr: *mut u8, len: usize) -> i32;
}

#[cfg(target_arch = "wasm32")]
fn wasm_random_fill(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    let rc = unsafe { bw_random_fill(buf.as_mut_ptr(), buf.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(getrandom::Error::from(
            core::num::NonZeroU32::new(getrandom::Error::CUSTOM_START).unwrap(),
        ))
    }
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(wasm_random_fill);

/// The X25519 public half of a Noise static, matching snow's clamping.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*secret)).to_bytes()
}
