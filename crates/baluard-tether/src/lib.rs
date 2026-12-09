//! Browser tether protocol primitives (ADR 0114, pairing note revision 3).
//!
//! The crate hosts the three pieces the certified pairing design names as
//! implementation gates: the XN handshake harness ([`handshake`]), the
//! strict-CBOR QR payload codec ([`qr`]), and the shared byte-level
//! parameter builders ([`params`]). The ceremony state machine (TTL,
//! budgets, signatures) lands on top of these.
//!
//! Session frames run ChaCha20-Poly1305, the recorded exception to the
//! repo's AES-256-GCM invariant, fixed by ADR 0114 decision 3.

pub mod cbor;
pub mod handshake;
pub mod params;
pub mod qr;

pub use qr::{MAX_QR_BYTES, MAX_RELAY_URL, QrError, QrPayload};
