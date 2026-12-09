//! NK production-session helpers (pairing note step 10). Sessions run
//! against the pinned statics: the extension initiates with the pinned
//! phone static as its known responder key, and the phone answers as
//! the responder holding its per-pairing static.

use std::str::FromStr;

use snow::HandshakeState;

use crate::keys::PairingError;
use crate::params::SESSION_PATTERN;

/// Builds the extension-side NK initiator (it knows the pinned phone
/// static) and returns the state plus msg1.
pub fn session_initiator(
    pinned_phone_static: &[u8; 32],
    prologue: &[u8],
) -> Result<(HandshakeState, Vec<u8>), PairingError> {
    let params = snow::params::NoiseParams::from_str(SESSION_PATTERN)?;
    let mut hs = snow::Builder::new(params)
        .prologue(prologue)?
        .remote_public_key(pinned_phone_static)?
        .build_initiator()?;
    let mut buf = vec![0u8; 65535];
    let n = hs.write_message(&[], &mut buf)?;
    Ok((hs, buf[..n].to_vec()))
}

/// Builds the phone-side NK responder holding its per-pairing static.
/// The caller reads msg1 and writes msg2 on the returned state.
pub fn session_responder(
    own_static: &[u8; 32],
    prologue: &[u8],
) -> Result<HandshakeState, PairingError> {
    let params = snow::params::NoiseParams::from_str(SESSION_PATTERN)?;
    let hs = snow::Builder::new(params)
        .prologue(prologue)?
        .local_private_key(own_static)?
        .build_responder()?;
    Ok(hs)
}

/// Completes the NK handshake from the phone side and returns both
/// transports plus the final handshake hash (test helper shape; the
/// production shells drive the same steps over the relay).
pub fn complete_responder(
    mut hs: HandshakeState,
    msg1: &[u8],
) -> Result<(TransportStatePair, [u8; 32]), PairingError> {
    let mut buf = vec![0u8; 65535];
    let n = hs.read_message(msg1, &mut buf)?;
    let _ = n;
    let m2 = hs.write_message(&[], &mut buf)?;
    let msg2 = buf[..m2].to_vec();
    let hash: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| PairingError::Internal)?;
    let phone = hs.into_transport_mode()?;
    Ok((TransportStatePair { phone, msg2 }, hash))
}

/// The phone's transport plus the msg2 bytes the extension still needs.
pub struct TransportStatePair {
    pub phone: snow::TransportState,
    pub msg2: Vec<u8>,
}

/// Completes the NK handshake from the extension side.
pub fn complete_initiator(
    mut hs: HandshakeState,
    msg2: &[u8],
) -> Result<snow::TransportState, PairingError> {
    let mut buf = vec![0u8; 65535];
    let n = hs.read_message(msg2, &mut buf)?;
    let _ = n;
    Ok(hs.into_transport_mode()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{SUITE_V1, session_prologue};

    #[test]
    fn nk_session_round_trips_payloads_with_authenticated_prologue() {
        let pairing_static = [7u8; 32];
        let pairing_id = [3u8; 16];
        let session_rid = [4u8; 16];
        let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
        let pinned_public = crate::x25519_public(&pairing_static);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue).unwrap();
        let (mut pair, hash) = complete_responder(
            session_responder(&pairing_static, &prologue).unwrap(),
            &msg1,
        )
        .unwrap();
        let mut extension = complete_initiator(initiator, &pair.msg2).unwrap();
        let _ = hash;

        let mut buf = vec![0u8; 65535];
        let n = extension.write_message(b"open vault", &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let n = pair.phone.read_message(&wire, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"open vault");
        let n = pair.phone.write_message(b"ack", &mut buf).unwrap();
        let wire = buf[..n].to_vec();
        let n = extension.read_message(&wire, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ack");
    }

    #[test]
    fn swapped_session_ids_break_the_handshake() {
        let pairing_static = [7u8; 32];
        let prologue_a = session_prologue(SUITE_V1, &[1u8; 16], &[2u8; 16]);
        let prologue_b = session_prologue(SUITE_V1, &[1u8; 16], &[9u8; 16]);
        let pinned_public = crate::x25519_public(&pairing_static);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue_a).unwrap();
        let mut responder = session_responder(&pairing_static, &prologue_b).unwrap();
        let mut buf = vec![0u8; 65535];
        assert!(responder.read_message(&msg1, &mut buf).is_err());
        let _ = initiator;
    }
}
