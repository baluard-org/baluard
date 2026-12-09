//! XN ceremony handshake harness (pairing note step 3-6 and the Limits
//! implementation gate).
//!
//! The certified note forbids production tether code until this harness
//! re-runs Spike E's checks with `Noise_XN_25519_ChaChaPoly_BLAKE2s`,
//! since Spike E exercised only IK. The tests in this module are that
//! rerun, kept regression-locked: pattern support, the ceremony
//! prologue binding, the zero-length payload wire shape, possession
//! proof through the msg2 tag, replay burn behavior, and transport
//! round-trips.

use std::str::FromStr;

use snow::{HandshakeState, TransportState};

use crate::params::pairing_prologue;

/// Builds the phone-side initiator: the fresh per-pairing Noise static
/// rides msg3, so the builder carries it as the local private key.
pub fn phone_initiator(
    prologue: &[u8],
    phone_noise_static: &[u8],
) -> Result<HandshakeState, snow::Error> {
    let params = snow::params::NoiseParams::from_str(crate::params::CEREMONY_PATTERN)?;
    snow::Builder::new(params)
        .prologue(prologue)?
        .local_private_key(phone_noise_static)?
        .build_initiator()
}

/// Builds the extension-side responder: no Noise static exists in the
/// browser; authentication rides the signed frames above the cipher.
pub fn extension_responder(prologue: &[u8]) -> Result<HandshakeState, snow::Error> {
    let params = snow::params::NoiseParams::from_str(crate::params::CEREMONY_PATTERN)?;
    snow::Builder::new(params)
        .prologue(prologue)?
        .build_responder()
}

/// Generates a fresh X25519 static for the phone's per-pairing key.
pub fn fresh_phone_noise_static() -> Result<snow::Keypair, snow::Error> {
    let params = snow::params::NoiseParams::from_str(crate::params::CEREMONY_PATTERN)?;
    snow::Builder::new(params).generate_keypair()
}

/// Handshake message length bounds (zero-length payloads): XN writes
/// `e` (32), `e,ee` (48), `s,se` (48 + 16 tag) plus any payload.
pub const MSG1_LEN: usize = 32;
pub const MSG2_LEN: usize = 48;
pub const MSG3_LEN: usize = 64;

/// Drives the full ceremony handshake with zero-length payloads and
/// returns both transport halves plus the shared handshake hash.
pub fn run_ceremony(
    rid: &[u8; 16],
    secret: &[u8; 16],
) -> Result<(TransportState, TransportState, [u8; 32]), snow::Error> {
    let static_kp = fresh_phone_noise_static()?;
    let prologue = pairing_prologue(crate::params::SUITE_V1, rid, secret);
    let mut phone = phone_initiator(&prologue, &static_kp.private)?;
    let mut ext = extension_responder(&prologue)?;

    let mut wire = Vec::with_capacity(65535);
    let mut buf = vec![0u8; 65535];
    let n = phone.write_message(&[], &mut buf)?;
    assert_eq!(n, MSG1_LEN, "msg1 shape");
    wire.clear();
    wire.extend_from_slice(&buf[..n]);
    let n = ext.read_message(&wire, &mut buf)?;
    assert_eq!(n, 0, "msg1 payload must be empty");

    let n = ext.write_message(&[], &mut buf)?;
    assert_eq!(n, MSG2_LEN, "msg2 shape");
    wire.clear();
    wire.extend_from_slice(&buf[..n]);
    let n = phone.read_message(&wire, &mut buf)?;
    assert_eq!(n, 0, "msg2 payload must be empty");

    let n = phone.write_message(&[], &mut buf)?;
    assert_eq!(n, MSG3_LEN, "msg3 shape");
    wire.clear();
    wire.extend_from_slice(&buf[..n]);
    let n = ext.read_message(&wire, &mut buf)?;
    assert_eq!(n, 0, "msg3 payload must be empty");

    let hash = ext.get_handshake_hash();
    let hash: [u8; 32] = hash.try_into().expect("blake2s hash is 32 bytes");
    assert_eq!(hash, phone.get_handshake_hash());

    let ext_transport = ext.into_transport_mode()?;
    let phone_transport = phone.into_transport_mode()?;
    Ok((phone_transport, ext_transport, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid_secret() -> ([u8; 16], [u8; 16]) {
        ([7u8; 16], [9u8; 16])
    }

    /// Gate 1: the pattern is snow-parseable before anything else is
    /// built on it.
    #[test]
    fn ceremony_pattern_parses() {
        let parsed = snow::params::NoiseParams::from_str(crate::params::CEREMONY_PATTERN).unwrap();
        assert_eq!(parsed.name, crate::params::CEREMONY_PATTERN);
    }

    /// Gate 2: the full XN handshake with the ceremony prologue and
    /// zero-length payloads completes and locks one transcript hash.
    #[test]
    fn full_ceremony_handshake_round_trips() {
        let (rid, secret) = rid_secret();
        let (mut phone, mut ext, hash) = run_ceremony(&rid, &secret).unwrap();

        let mut buf = vec![0u8; 65535];
        let n = phone.write_message(b"ping", &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let n = ext.read_message(&wire, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ping");
        let n = ext.write_message(b"pong", &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let n = phone.read_message(&wire, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
        let _ = hash;
    }

    /// Possession proof: an initiator that hashed a different secret
    /// cannot read msg2, because `h` rides the AEAD associated data.
    #[test]
    fn wrong_secret_fails_the_msg2_tag() {
        let (rid, secret) = rid_secret();
        let static_kp = fresh_phone_noise_static().unwrap();
        let wrong_secret = [8u8; 16];
        let mut attacker = phone_initiator(
            &pairing_prologue(crate::params::SUITE_V1, &rid, &wrong_secret),
            &static_kp.private,
        )
        .unwrap();
        let mut ext =
            extension_responder(&pairing_prologue(crate::params::SUITE_V1, &rid, &secret)).unwrap();

        let mut wire;
        let mut buf = vec![0u8; 65535];
        let n = attacker.write_message(&[], &mut buf).unwrap();
        wire = buf[..n].to_vec();
        let _n = ext.read_message(&wire, &mut buf).unwrap();
        let n = ext.write_message(&[], &mut buf).unwrap();
        wire = buf[..n].to_vec();
        assert!(attacker.read_message(&wire, &mut buf).is_err());
    }

    /// The rid binds too: same secret, different rid, same failure.
    #[test]
    fn wrong_rid_fails_the_msg2_tag() {
        let (rid, secret) = rid_secret();
        let static_kp = fresh_phone_noise_static().unwrap();
        let wrong_rid = [8u8; 16];
        let mut attacker = phone_initiator(
            &pairing_prologue(crate::params::SUITE_V1, &wrong_rid, &secret),
            &static_kp.private,
        )
        .unwrap();
        let mut ext =
            extension_responder(&pairing_prologue(crate::params::SUITE_V1, &rid, &secret)).unwrap();

        let mut buf = vec![0u8; 65535];
        let n = attacker.write_message(&[], &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let _n = ext.read_message(&wire, &mut buf).unwrap();
        let n = ext.write_message(&[], &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        assert!(attacker.read_message(&wire, &mut buf).is_err());
    }

    /// msg1 carries no ciphertext, so a relay cannot tell a replay
    /// from a retry: the fresh extension instance accepts it and the
    /// phone that owns the ephemeral completes the handshake. The cost
    /// lands on the extension's attempt budget (relay DoS, bounded by
    /// the TTL), never on the phone.
    #[test]
    fn replayed_msg1_is_indistinguishable_from_a_retry() {
        let (rid, secret) = rid_secret();
        let static_kp = fresh_phone_noise_static().unwrap();
        let prologue = pairing_prologue(crate::params::SUITE_V1, &rid, &secret);
        let mut phone = phone_initiator(&prologue, &static_kp.private).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = phone.write_message(&[], &mut buf).unwrap();
        let captured = buf[..n].to_vec();

        // The relay replays the captured msg1 at a fresh extension.
        let mut ext2 = extension_responder(&prologue).unwrap();
        ext2.read_message(&captured, &mut buf).unwrap();
        let m2 = ext2.write_message(&[], &mut buf).unwrap();
        let wire = buf[..m2].to_vec();
        let n = phone.read_message(&wire, &mut buf).unwrap();
        assert_eq!(n, 0);
        let m3 = phone.write_message(&[], &mut buf).unwrap();
        assert_eq!(m3, MSG3_LEN);
        let wire = buf[..m3].to_vec();
        let n = ext2.read_message(&wire, &mut buf).unwrap();
        assert_eq!(n, 0);
        assert_eq!(phone.get_handshake_hash(), ext2.get_handshake_hash());
    }

    /// Non-empty handshake payloads are detectable on the wire, which
    /// is what lets the ceremony enforce the zero-length rule with the
    /// generic error.
    #[test]
    fn nonempty_payload_is_detectable() {
        let (rid, secret) = rid_secret();
        let static_kp = fresh_phone_noise_static().unwrap();
        let prologue = pairing_prologue(crate::params::SUITE_V1, &rid, &secret);
        let mut phone = phone_initiator(&prologue, &static_kp.private).unwrap();
        let mut ext = extension_responder(&prologue).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = phone.write_message(&[0xAA], &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let n = ext.read_message(&wire, &mut buf).unwrap();
        assert_eq!(&buf[..n], &[0xAA]);
    }

    /// Tampered transport frames fail the AEAD verify.
    #[test]
    fn tampered_transport_frame_fails() {
        let (rid, secret) = rid_secret();
        let (mut phone, mut ext, _) = run_ceremony(&rid, &secret).unwrap();
        let mut buf = vec![0u8; 65535];
        let n = phone.write_message(b"ping", &mut buf).unwrap();
        buf[n - 1] ^= 0x01;
        let wire = buf[..n].to_vec();
        assert!(ext.read_message(&wire, &mut buf).is_err());
    }
}
