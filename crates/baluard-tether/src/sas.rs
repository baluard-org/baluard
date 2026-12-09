//! The 40-bit SAS and identity fingerprints shown on both confirmation
//! screens (pairing note step 8). The SAS byte-level derivation is an
//! implementation constant: HKDF-SHA256 over the final handshake hash
//! with the protocol context as salt, the SAS label plus suite as info,
//! first 8 bytes big-endian reduced mod 10^12, displayed as two 6-digit
//! groups.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use crate::params::{PROTOCOL_CONTEXT, SAS_LABEL};

/// Derives the 12-digit SAS from the final handshake hash and suite.
pub fn sas_digits(handshake_hash: &[u8; 32], suite: u8) -> String {
    sas_digits_with_modulus(handshake_hash, suite, 1_000_000_000_000)
}

/// `sas_digits` with an explicit modulus. `#[doc(hidden)]` test seam:
/// the production 10^12 space makes a positive grind match untestable,
/// and a small-modulus control is how the grind harness proves it
/// bites.
#[doc(hidden)]
pub fn sas_digits_with_modulus(handshake_hash: &[u8; 32], suite: u8, modulus: u64) -> String {
    let hk = Hkdf::<Sha256>::new(Some(PROTOCOL_CONTEXT), handshake_hash);
    let mut info = Vec::with_capacity(SAS_LABEL.len() + 1);
    info.extend_from_slice(SAS_LABEL);
    info.push(suite);
    let mut okm = [0u8; 8];
    hk.expand(&info, &mut okm)
        .expect("8-byte okm always fits sha256 output");
    let value = u64::from_be_bytes(okm) % modulus;
    // Digit count of the largest representable value, not of the
    // modulus itself (10^12 has 13 characters but 12-digit values).
    let digits = (modulus - 1).to_string().len();
    format!("{:0width$}", value, width = digits)
        .as_bytes()
        .rchunks(6)
        .rev()
        .map(|g| String::from_utf8_lossy(g).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Short identity fingerprint for the confirmation screens: first 8
/// bytes of SHA-256 over the public key, 16 hex chars in 4 groups.
pub fn key_fingerprint(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    digest[..8]
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sas_is_12_digits_in_two_groups() {
        let sas = sas_digits(&[7u8; 32], crate::params::SUITE_V1);
        assert_eq!(sas.len(), 13);
        let mut parts = sas.split(' ');
        let a = parts.next().unwrap();
        let b = parts.next().unwrap();
        assert_eq!(parts.next(), None);
        assert_eq!(a.len(), 6);
        assert_eq!(b.len(), 6);
        assert!(sas.chars().all(|c| c.is_ascii_digit() || c == ' '));
    }

    #[test]
    fn sas_is_deterministic_and_input_sensitive() {
        let a = sas_digits(&[7u8; 32], crate::params::SUITE_V1);
        let b = sas_digits(&[7u8; 32], crate::params::SUITE_V1);
        let c = sas_digits(&[8u8; 32], crate::params::SUITE_V1);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn fingerprint_is_16_hex_chars_in_four_groups() {
        let fp = key_fingerprint(&[3u8; 32]);
        // 8 bytes as 8 hex pairs joined by 7 spaces.
        assert_eq!(fp.len(), 23);
        assert_eq!(fp.split(' ').count(), 8);
        assert!(fp.chars().all(|c| c.is_ascii_hexdigit() || c == ' '));
    }
}
