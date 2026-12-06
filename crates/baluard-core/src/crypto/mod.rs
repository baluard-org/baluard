//! Cryptographic primitives: KDF, AEAD, HKDF, HPKE, signatures.
//!
//! D1: Argon2id only. D2: Bounded profiles. D3: AEAD envelope.

pub mod aead;
pub mod cert;
pub mod device_enroll;
pub mod hkdf_derive;
pub mod hpke_wrap;
pub mod kdf;
pub mod pq_sig;
pub mod signature;
pub mod ssh_hybrid;
pub mod standalone_access;
pub mod totp;
#[cfg(feature = "passkey-ceremony")]
pub mod webauthn;
