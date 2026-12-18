//! NK production-session helpers (pairing note step 10). Sessions run
//! against the pinned statics: the extension initiates with the pinned
//! phone static as its known responder key, and the phone answers as
//! the responder holding its per-pairing static.
//!
//! Device authentication (ADR 0114 item 3): the extension's identity
//! signature is MANDATORY and rides transport frame 1 (counter 0)
//! together with the echo of the responder's msg2 nonce. The phone
//! executes nothing past the handshake until the AEAD, the echo and
//! the signature all verify; every failure poisons the session so the
//! shell's only option is to close it.

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use snow::HandshakeState;

use crate::keys::{PairingError, TetherIdentityKey};
use crate::params::{
    ED25519_KEY_LEN, EXT_ALG_ED25519, SESSION_EPHEMERAL_CACHE_MAX, SESSION_EPHEMERAL_TTL_MS,
    SESSION_FRAME1_DEADLINE_MS, SESSION_FRAME1_LEN, SESSION_MSG1_LEN, SESSION_NONCE_LEN,
    SESSION_PATTERN, SUITE_V1, session_frame1_sig_input,
};

/// Builds the extension-side NK initiator (it knows the pinned phone
/// static) and returns the state plus msg1. The msg1 payload carries
/// `version || unix-ms` (ADR item 3).
pub fn session_initiator(
    pinned_phone_static: &[u8; 32],
    prologue: &[u8],
    now_ms: u64,
) -> Result<(HandshakeState, Vec<u8>), PairingError> {
    let params = snow::params::NoiseParams::from_str(SESSION_PATTERN)?;
    let mut hs = snow::Builder::new(params)
        .prologue(prologue)?
        .remote_public_key(pinned_phone_static)?
        .build_initiator()?;
    let mut payload = Vec::with_capacity(SESSION_MSG1_LEN);
    payload.push(SUITE_V1);
    payload.extend_from_slice(&now_ms.to_be_bytes());
    let mut buf = vec![0u8; 65535];
    let n = hs.write_message(&payload, &mut buf)?;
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

/// Completes the NK handshake from the extension side and returns the
/// transport, the handshake hash and the responder's fresh nonce the
/// frame 1 must echo.
pub fn complete_initiator_ext(
    mut hs: HandshakeState,
    msg2: &[u8],
) -> Result<(snow::TransportState, [u8; 32], [u8; 32]), PairingError> {
    let mut buf = vec![0u8; 65535];
    let n = hs.read_message(msg2, &mut buf)?;
    if n != SESSION_NONCE_LEN {
        return Err(PairingError::LengthViolation);
    }
    let mut nonce = [0u8; SESSION_NONCE_LEN];
    nonce.copy_from_slice(&buf[..SESSION_NONCE_LEN]);
    let hash: [u8; 32] = hs
        .get_handshake_hash()
        .try_into()
        .map_err(|_| PairingError::Internal)?;
    Ok((hs.into_transport_mode()?, hash, nonce))
}

/// Overhead slack (tag plus small-type fields) for transport buffers.
const SESSION_SLACK: usize = 128;

/// Shared seen-ephemeral cache for one pairing: every responder session
/// on the same pairing must see the same cache or a replayed msg1 slips
/// through a fresh session object (ADR item 3). The owner is the
/// pairing-level state; entries are `(ephemeral, seen_at_ms)`.
pub type ReplayCache = Arc<Mutex<Vec<([u8; 32], u64)>>>;

/// Phone-side session phases. `Fault` is terminal: a failed frame-1
/// check destroyed the transport and the shell must close.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PhonePhase {
    /// Responder armed, waiting for msg1.
    Handshake,
    /// msg2 sent; waiting for the extension's signed frame 1.
    AwaitingFrame1 { nonce: [u8; 32], deadline_ms: u64 },
    /// Frame 1 verified; application frames may flow.
    Live,
    /// A frame-1 check failed; the session is destroyed.
    Fault,
}

/// The phone's production NK session (responder side). The shell feeds
/// it the extension's msg1 from the relay, seals msg2 back, then
/// verifies the extension's signed frame 1 before any application
/// frame. The session static is the per-pairing static the ceremony
/// generated (see [`crate::ceremony::PhonePairing::session_static`]).
pub struct PhoneSession {
    hs: Option<HandshakeState>,
    transport: Option<snow::TransportState>,
    hash: Option<[u8; 32]>,
    phase: PhonePhase,
    /// Replay cache shared across every session of this pairing.
    ephemerals: ReplayCache,
}

impl PhoneSession {
    /// Arms the responder; returns nothing on the wire until
    /// [`Self::answer`] consumes the extension's msg1.
    pub fn new(
        own_static: &[u8; 32],
        prologue: &[u8],
        ephemerals: ReplayCache,
    ) -> Result<Self, PairingError> {
        Ok(Self {
            hs: Some(session_responder(own_static, prologue)?),
            transport: None,
            hash: None,
            phase: PhonePhase::Handshake,
            ephemerals,
        })
    }

    /// Consumes the extension's session msg1 and returns msg2 carrying
    /// the fresh 32-byte CSPRNG nonce. The transport exists afterwards
    /// but stays gated: no application frame flows until
    /// [`Self::verify_frame1`] succeeds.
    pub fn answer(&mut self, msg1: &[u8], now_ms: u64) -> Result<Vec<u8>, PairingError> {
        let mut hs = self.hs.take().ok_or(PairingError::Phase)?;
        // NK msg1 shape: ephemeral || payload || tag. Parse and check
        // the replay cache before any DH (ADR item 3).
        if msg1.len() < 32 + SESSION_MSG1_LEN + 16 {
            return Err(PairingError::LengthViolation);
        }
        let mut ephemeral = [0u8; 32];
        ephemeral.copy_from_slice(&msg1[..32]);
        {
            let mut cache = self.ephemerals.lock().map_err(|_| PairingError::Internal)?;
            cache.retain(|(_, seen)| now_ms.saturating_sub(*seen) <= SESSION_EPHEMERAL_TTL_MS);
            while cache.len() >= SESSION_EPHEMERAL_CACHE_MAX {
                cache.remove(0);
            }
            if cache.iter().any(|(e, _)| e == &ephemeral) {
                return Err(PairingError::Replay);
            }
        }

        let mut buf = vec![0u8; 65535];
        let n = hs.read_message(msg1, &mut buf)?;
        // The record lands only after the AEAD verified: a junk-msg1
        // flood cannot evict legitimate cache entries (ADR item 3
        // checks the cache before any DH, but records only successes).
        {
            let mut cache = self.ephemerals.lock().map_err(|_| PairingError::Internal)?;
            cache.push((ephemeral, now_ms));
            while cache.len() >= SESSION_EPHEMERAL_CACHE_MAX {
                cache.remove(0);
            }
        }
        if n != SESSION_MSG1_LEN || buf[0] != SUITE_V1 {
            return Err(PairingError::LengthViolation);
        }
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&buf[1..9]);
        let ts = u64::from_be_bytes(ts_bytes);
        if ts.abs_diff(now_ms) > crate::params::TIMESTAMP_SKEW_MS {
            return Err(PairingError::TimestampSkew);
        }

        let mut nonce = [0u8; SESSION_NONCE_LEN];
        nonce.copy_from_slice(&crate::random_bytes(SESSION_NONCE_LEN)?);
        let m2 = hs.write_message(&nonce, &mut buf)?;
        let msg2 = buf[..m2].to_vec();
        let hash: [u8; 32] = hs
            .get_handshake_hash()
            .try_into()
            .map_err(|_| PairingError::Internal)?;
        self.transport = Some(hs.into_transport_mode()?);
        self.hash = Some(hash);
        self.phase = PhonePhase::AwaitingFrame1 {
            nonce,
            deadline_ms: now_ms.saturating_add(SESSION_FRAME1_DEADLINE_MS),
        };
        Ok(msg2)
    }

    /// Verifies the extension's transport frame 1 (counter 0): exact
    /// 96-byte plaintext, nonce echo, Ed25519 signature over the
    /// device-auth input. Any failure poisons the session; the shell
    /// closes it.
    pub fn verify_frame1(
        &mut self,
        wire: &[u8],
        now_ms: u64,
        ext_alg: u8,
        ext_key: &[u8],
    ) -> Result<(), PairingError> {
        let PhonePhase::AwaitingFrame1 { nonce, deadline_ms } = self.phase else {
            return Err(PairingError::Phase);
        };
        if now_ms > deadline_ms {
            return Err(self.poison(PairingError::Timeout));
        }
        let mut plaintext = [0u8; SESSION_FRAME1_LEN];
        match self
            .transport
            .as_mut()
            .ok_or(PairingError::Phase)?
            .read_message(wire, &mut plaintext)
        {
            Ok(n) if n == SESSION_FRAME1_LEN => {}
            Ok(_) => return Err(self.poison(PairingError::LengthViolation)),
            Err(e) => return Err(self.poison(PairingError::Snow(e.to_string()))),
        }
        let mut echo = [0u8; SESSION_NONCE_LEN];
        echo.copy_from_slice(&plaintext[..SESSION_NONCE_LEN]);
        if echo != nonce {
            return Err(self.poison(PairingError::Signature));
        }
        if ext_alg != EXT_ALG_ED25519 || ext_key.len() != ED25519_KEY_LEN {
            return Err(self.poison(PairingError::LengthViolation));
        }
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&plaintext[SESSION_NONCE_LEN..]);
        let hash = self.hash.ok_or(PairingError::Internal)?;
        let key: &[u8; ED25519_KEY_LEN] = ext_key
            .try_into()
            .map_err(|_| PairingError::LengthViolation)?;
        let msg = session_frame1_sig_input(SUITE_V1, &hash, crate::params::ROLE_EXTENSION);
        if let Err(e) = TetherIdentityKey::verify(key, &msg, &signature) {
            return Err(self.poison(e));
        }
        self.phase = PhonePhase::Live;
        Ok(())
    }

    /// The `(handshake hash, expected nonce echo)` an authenticated
    /// session must still prove. Both values crossed the wire or are
    /// derived from it; this exists so a shell or test can build the
    /// extension-side frame 1 without re-running the handshake.
    pub fn pending_auth(&self) -> Option<([u8; 32], [u8; 32])> {
        match self.phase {
            PhonePhase::AwaitingFrame1 { nonce, .. } => Some((self.hash?, nonce)),
            _ => None,
        }
    }

    /// Destroys the session and returns `err`: one shared failure path
    /// for every frame-1 check (ADR item 3).
    fn poison(&mut self, err: PairingError) -> PairingError {
        self.transport = None;
        self.phase = PhonePhase::Fault;
        err
    }

    fn live(&self) -> Result<(), PairingError> {
        match self.phase {
            PhonePhase::Live => Ok(()),
            _ => Err(PairingError::Phase),
        }
    }

    fn transport(&mut self) -> Result<&mut snow::TransportState, PairingError> {
        self.live()?;
        self.transport.as_mut().ok_or(PairingError::Phase)
    }

    /// Seals one application frame for the extension. Requires a
    /// verified frame 1.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let t = self.transport()?;
        let mut buf = vec![0u8; plaintext.len() + SESSION_SLACK];
        let n = t
            .write_message(plaintext, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Opens one sealed frame from the extension. Requires a verified
    /// frame 1.
    pub fn open(&mut self, wire: &[u8]) -> Result<Vec<u8>, PairingError> {
        let t = self.transport()?;
        let mut buf = vec![0u8; wire.len() + SESSION_SLACK];
        let n = t
            .read_message(wire, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::{SUITE_V1, session_frame1_sig_input, session_prologue};

    const NOW: u64 = 1_700_000_000_000;

    fn fresh_cache() -> ReplayCache {
        Arc::new(Mutex::new(Vec::new()))
    }

    /// Drives the phone and a raw extension to the Live phase.
    /// Returns (phone, transport, hash, nonce).
    fn live_pair(
        pairing_static: [u8; 32],
        ext: &TetherIdentityKey,
    ) -> (PhoneSession, snow::TransportState, [u8; 32], [u8; 32]) {
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&pairing_static);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        let mut session = PhoneSession::new(&pairing_static, &prologue, fresh_cache()).unwrap();
        let msg2 = session.answer(&msg1, NOW).unwrap();
        let (mut transport, hash, nonce) = complete_initiator_ext(initiator, &msg2).unwrap();
        let sig = ext.sign(&session_frame1_sig_input(
            SUITE_V1,
            &hash,
            crate::params::ROLE_EXTENSION,
        ));
        let mut frame = [0u8; SESSION_FRAME1_LEN];
        frame[..32].copy_from_slice(&nonce);
        frame[32..].copy_from_slice(&sig);
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(&frame, &mut buf).unwrap();
        session
            .verify_frame1(
                &buf[..n],
                NOW + 100,
                crate::params::EXT_ALG_ED25519,
                &ext.public_bytes(),
            )
            .unwrap();
        (session, transport, hash, nonce)
    }

    #[test]
    fn phone_session_answers_and_gates_on_frame1() {
        let ext = TetherIdentityKey::from_seed([0x11; 32]);
        let (mut session, mut transport, _, _) = live_pair([9u8; 32], &ext);

        // Application frames only flow after the verified frame 1.
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(b"ping", &mut buf).unwrap();
        let opened = session.open(&buf[..n]).unwrap();
        assert_eq!(opened, b"ping");
        let pong = session.seal(b"pong:Pixel").unwrap();
        let n = transport.read_message(&pong, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong:Pixel");
    }

    #[test]
    fn seal_and_open_refuse_work_before_frame1() {
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let mut session = PhoneSession::new(&[1u8; 32], &prologue, fresh_cache()).unwrap();
        assert!(matches!(session.seal(b"x"), Err(PairingError::Phase)));
        assert!(matches!(session.open(b"x"), Err(PairingError::Phase)));
        let pinned_public = crate::x25519_public(&[1u8; 32]);
        let (_, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        session.answer(&msg1, NOW).unwrap();
        assert!(matches!(session.seal(b"x"), Err(PairingError::Phase)));
        assert!(matches!(session.open(b"x"), Err(PairingError::Phase)));
        assert!(matches!(
            session.answer(&msg1, NOW),
            Err(PairingError::Phase)
        ));
    }

    #[test]
    fn wrong_signature_key_poisons_the_session() {
        let ext = TetherIdentityKey::from_seed([0x21; 32]);
        let impostor = TetherIdentityKey::from_seed([0x22; 32]);
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&[3u8; 32]);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        let mut session = PhoneSession::new(&[3u8; 32], &prologue, fresh_cache()).unwrap();
        let msg2 = session.answer(&msg1, NOW).unwrap();
        let (mut transport, hash, nonce) = complete_initiator_ext(initiator, &msg2).unwrap();
        let sig = impostor.sign(&session_frame1_sig_input(
            SUITE_V1,
            &hash,
            crate::params::ROLE_EXTENSION,
        ));
        let mut frame = [0u8; SESSION_FRAME1_LEN];
        frame[..32].copy_from_slice(&nonce);
        frame[32..].copy_from_slice(&sig);
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(&frame, &mut buf).unwrap();
        let err = session
            .verify_frame1(
                &buf[..n],
                NOW + 100,
                crate::params::EXT_ALG_ED25519,
                &ext.public_bytes(),
            )
            .unwrap_err();
        assert_eq!(err, PairingError::Signature);
        // Poisoned: nothing flows afterwards.
        assert!(matches!(session.seal(b"x"), Err(PairingError::Phase)));
        let _ = transport;
    }

    #[test]
    fn wrong_nonce_echo_poisons_the_session() {
        let ext = TetherIdentityKey::from_seed([0x31; 32]);
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&[4u8; 32]);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        let mut session = PhoneSession::new(&[4u8; 32], &prologue, fresh_cache()).unwrap();
        let msg2 = session.answer(&msg1, NOW).unwrap();
        let (mut transport, hash, _) = complete_initiator_ext(initiator, &msg2).unwrap();
        let sig = ext.sign(&session_frame1_sig_input(
            SUITE_V1,
            &hash,
            crate::params::ROLE_EXTENSION,
        ));
        let mut frame = [0u8; SESSION_FRAME1_LEN];
        frame[..32].copy_from_slice(&[0u8; 32]);
        frame[32..].copy_from_slice(&sig);
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(&frame, &mut buf).unwrap();
        let err = session
            .verify_frame1(
                &buf[..n],
                NOW + 100,
                crate::params::EXT_ALG_ED25519,
                &ext.public_bytes(),
            )
            .unwrap_err();
        assert_eq!(err, PairingError::Signature);
        let _ = transport;
    }

    #[test]
    fn frame1_after_the_deadline_is_refused_and_poisons() {
        let ext = TetherIdentityKey::from_seed([0x41; 32]);
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&[5u8; 32]);
        let (initiator, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        let mut session = PhoneSession::new(&[5u8; 32], &prologue, fresh_cache()).unwrap();
        let msg2 = session.answer(&msg1, NOW).unwrap();
        let (mut transport, hash, nonce) = complete_initiator_ext(initiator, &msg2).unwrap();
        let sig = ext.sign(&session_frame1_sig_input(
            SUITE_V1,
            &hash,
            crate::params::ROLE_EXTENSION,
        ));
        let mut frame = [0u8; SESSION_FRAME1_LEN];
        frame[..32].copy_from_slice(&nonce);
        frame[32..].copy_from_slice(&sig);
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(&frame, &mut buf).unwrap();
        let err = session
            .verify_frame1(
                &buf[..n],
                NOW + SESSION_FRAME1_DEADLINE_MS + 1,
                crate::params::EXT_ALG_ED25519,
                &ext.public_bytes(),
            )
            .unwrap_err();
        assert_eq!(err, PairingError::Timeout);
        assert!(matches!(session.seal(b"x"), Err(PairingError::Phase)));
        let _ = transport;
    }

    #[test]
    fn replayed_msg1_ephemeral_is_refused() {
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&[6u8; 32]);
        let (_, msg1) = session_initiator(&pinned_public, &prologue, NOW).unwrap();
        let cache = fresh_cache();
        let mut session = PhoneSession::new(&[6u8; 32], &prologue, cache.clone()).unwrap();
        session.answer(&msg1, NOW).unwrap();
        // A second session object on the same pairing sees the same
        // cache and refuses the replayed ephemeral.
        let mut session2 = PhoneSession::new(&[6u8; 32], &prologue, cache).unwrap();
        assert!(matches!(
            session2.answer(&msg1, NOW + 1_000),
            Err(PairingError::Replay)
        ));
    }

    #[test]
    fn stale_msg1_timestamp_is_refused() {
        let prologue = session_prologue(SUITE_V1, &[5u8; 16], &[6u8; 16]);
        let pinned_public = crate::x25519_public(&[7u8; 32]);
        let (_, msg1) = session_initiator(
            &pinned_public,
            &prologue,
            NOW - 4 * crate::params::TIMESTAMP_SKEW_MS,
        )
        .unwrap();
        let mut session = PhoneSession::new(&[7u8; 32], &prologue, fresh_cache()).unwrap();
        assert!(matches!(
            session.answer(&msg1, NOW),
            Err(PairingError::TimestampSkew)
        ));
    }

    #[test]
    fn nk_session_round_trips_payloads_with_authenticated_prologue() {
        let ext = TetherIdentityKey::from_seed([0x51; 32]);
        let (mut session, mut transport, _, _) = live_pair([7u8; 32], &ext);
        let mut buf = vec![0u8; 65535];
        let n = transport.write_message(b"open vault", &mut buf).unwrap();
        let opened = session.open(&buf[..n]).unwrap();
        assert_eq!(opened, b"open vault");
        let ack = session.seal(b"ack").unwrap();
        let n = transport.read_message(&ack, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"ack");
    }

    #[test]
    fn swapped_session_ids_break_the_handshake() {
        let prologue_a = session_prologue(SUITE_V1, &[1u8; 16], &[2u8; 16]);
        let prologue_b = session_prologue(SUITE_V1, &[1u8; 16], &[9u8; 16]);
        let pinned_public = crate::x25519_public(&[1u8; 32]);
        let (_, msg1) = session_initiator(&pinned_public, &prologue_a, NOW).unwrap();
        let mut responder = session_responder(&[1u8; 32], &prologue_b).unwrap();
        let mut buf = vec![0u8; 65535];
        assert!(responder.read_message(&msg1, &mut buf).is_err());
    }
}
