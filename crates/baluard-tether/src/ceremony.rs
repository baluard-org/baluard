//! The pure pairing-ceremony state machines (certified pairing note
//! steps 3-10). No I/O lives here: methods take wire bytes and a
//! caller-supplied monotonic `now_ms`, return outgoing bytes or a
//! [`PairingError`], and leave all relay/socket handling to the client
//! shells. Every wire-visible failure maps to the single generic
//! `pairing_failed` outcome; the detailed [`PairingError`] stays local.

use std::str::FromStr;

use snow::{HandshakeState, TransportState};

use crate::frames::{self, AckFrame, ApprovalFrame, Frame1};
use crate::handshake::{extension_responder, phone_initiator};
use crate::keys::{
    CeremonyRid, PairingError, PairingId, SessionRid, TetherIdentityKey, TetherPairingSecret,
};
use crate::params::{
    ATTEMPT_BUDGET, CEREMONY_TTL_MS, ED25519_KEY_LEN, EXT_ALG_ED25519, PER_MESSAGE_TIMEOUT_MS,
    SUITE_V1, TENTATIVE_PIN_TTL_MS, TIMESTAMP_SKEW_MS,
};
use crate::qr::QrPayload;
use crate::sas;

/// Attempt budgets, timeouts, TTL, and skew, with the note's defaults.
/// Test code narrows them to keep runs fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairingLimits {
    pub attempts: u8,
    pub per_message_timeout_ms: u64,
    pub ceremony_ttl_ms: u64,
    pub timestamp_skew_ms: u64,
}

impl Default for PairingLimits {
    fn default() -> Self {
        Self {
            attempts: ATTEMPT_BUDGET,
            per_message_timeout_ms: PER_MESSAGE_TIMEOUT_MS,
            ceremony_ttl_ms: CEREMONY_TTL_MS,
            timestamp_skew_ms: TIMESTAMP_SKEW_MS,
        }
    }
}

impl PairingLimits {
    #[cfg(test)]
    pub fn fast() -> Self {
        Self {
            attempts: 2,
            per_message_timeout_ms: 200,
            ceremony_ttl_ms: 1_000,
            timestamp_skew_ms: 5_000,
        }
    }
}

/// The phone's committed pin after the ack arrives (step 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhonePin {
    pub ext_alg: u8,
    pub ext_key: Vec<u8>,
    pub pairing_id: PairingId,
    pub session_rid: SessionRid,
}

/// The extension's committed pins (step 9). Tentative until the first
/// NK session succeeds, and expired once
/// [`ExtensionPins::is_tentative`] turns false without a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionPins {
    pub phone_ident: [u8; ED25519_KEY_LEN],
    pub phone_static: [u8; 32],
    pub pairing_id: PairingId,
    pub session_rid: SessionRid,
    confirmed: bool,
    tentative_expires_ms: u64,
}

impl ExtensionPins {
    /// True while the pin still counts as tentative: not yet confirmed
    /// by a first NK session and not yet past the 10-minute expiry.
    pub fn is_tentative(&self, now_ms: u64) -> bool {
        !self.confirmed && now_ms < self.tentative_expires_ms
    }

    /// Marks the pins final after the first NK session succeeds.
    pub fn confirm_session(&mut self) {
        self.confirmed = true;
    }
}

/// SAS plus the peer fingerprint a client renders on its confirmation
/// screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SasPrompt {
    pub digits: String,
    pub peer_fingerprint: String,
}

// ---------------------------------------------------------------------------
// Phone (initiator)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PhonePhase {
    AwaitingMsg2 { deadline_ms: u64 },
    AwaitingUser,
    AwaitingAck { deadline_ms: u64 },
    Failed,
    Paired,
}

/// The phone side of the ceremony. It scans the QR, dials the relay,
/// and drives the XN handshake as initiator.
pub struct PhonePairing {
    qr: QrPayload,
    hs: Option<HandshakeState>,
    transport: Option<TransportState>,
    ident: TetherIdentityKey,
    phone_static: [u8; 32],
    pairing_id: PairingId,
    session_rid: SessionRid,
    handshake_hash: [u8; 32],
    sas: String,
    limits: PairingLimits,
    attempts_left: u8,
    expires_at_ms: u64,
    phase: PhonePhase,
    pin: Option<PhonePin>,
}

impl PhonePairing {
    /// Starts the ceremony: builds the XN initiator with a fresh
    /// per-pairing Noise static (decision 4) and returns msg1.
    pub fn start(
        qr: QrPayload,
        ident: TetherIdentityKey,
        now_ms: u64,
    ) -> Result<(Self, Vec<u8>), PairingError> {
        let params = snow::params::NoiseParams::from_str(crate::params::CEREMONY_PATTERN)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        let kp = snow::Builder::new(params).generate_keypair()?;
        let static_bytes: [u8; 32] = kp.private.try_into().map_err(|_| PairingError::Internal)?;
        Self::start_with_static(qr, ident, &static_bytes, now_ms)
    }

    /// `start` with the per-pairing static injected, for deterministic
    /// tests and for clients that mint the static on their side.
    pub fn start_with_static(
        qr: QrPayload,
        ident: TetherIdentityKey,
        phone_static: &[u8; 32],
        now_ms: u64,
    ) -> Result<(Self, Vec<u8>), PairingError> {
        let limits = PairingLimits::default();
        let prologue = crate::params::pairing_prologue(SUITE_V1, &qr.rid, &qr.secret);
        let mut hs = phone_initiator(&prologue, phone_static)?;
        let mut buf = vec![0u8; 65535];
        let n = hs.write_message(&[], &mut buf)?;
        let pairing_id = PairingId::new(crate::random16());
        let session_rid = SessionRid::new(crate::random16());
        let pairing = Self {
            qr,
            hs: Some(hs),
            transport: None,
            ident,
            phone_static: *phone_static,
            pairing_id,
            session_rid,
            handshake_hash: [0u8; 32],
            sas: String::new(),
            limits,
            attempts_left: limits.attempts,
            expires_at_ms: now_ms + limits.ceremony_ttl_ms,
            phase: PhonePhase::AwaitingMsg2 {
                deadline_ms: now_ms + limits.per_message_timeout_ms,
            },
            pin: None,
        };
        Ok((pairing, buf[..n].to_vec()))
    }

    pub fn attempts_left(&self) -> u8 {
        self.attempts_left
    }

    pub fn is_failed(&self) -> bool {
        self.phase == PhonePhase::Failed
    }

    pub fn is_paired(&self) -> bool {
        self.phase == PhonePhase::Paired
    }

    pub fn sas(&self) -> &str {
        &self.sas
    }

    /// The committed pin; present once [`Self::on_ack`] succeeded.
    pub fn pin(&self) -> Option<&PhonePin> {
        self.pin.as_ref()
    }

    /// The phone's per-pairing Noise static public half, the value the
    /// extension pins from msg3. The private half stays with the phone
    /// for the NK-responder role.
    pub fn phone_static_public(&self) -> [u8; 32] {
        crate::x25519_public(&self.phone_static)
    }

    fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    fn fail(&mut self, err: PairingError) -> PairingError {
        self.phase = PhonePhase::Failed;
        err
    }

    /// Burns one attempt. The last burn flips the phase to the terminal
    /// Failed state (step 11); the returned error still names the
    /// trigger so the client log keeps the local detail.
    fn burn(&mut self, err: PairingError) -> PairingError {
        if self.attempts_left <= 1 {
            self.phase = PhonePhase::Failed;
        } else {
            self.attempts_left -= 1;
        }
        err
    }

    /// msg2 arrived. Verifies the tag, builds msg3, and returns msg3
    /// plus the SAS prompt. A tag failure or timeout burns one attempt.
    pub fn on_msg2(
        &mut self,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<(Vec<u8>, SasPrompt), PairingError> {
        let deadline = match self.phase {
            PhonePhase::AwaitingMsg2 { deadline_ms } => deadline_ms,
            _ => return Err(PairingError::Phase),
        };
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        if now_ms > deadline {
            return Err(self.burn(PairingError::Timeout));
        }
        let Some(mut hs) = self.hs.take() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; 65535];
        let read = match hs.read_message(wire, &mut buf) {
            Ok(n) => n,
            Err(_) => {
                self.hs = Some(hs);
                return Err(self.burn(PairingError::TagFailure));
            }
        };
        if read != 0 {
            // Normative zero-length payload rule (step 4/5).
            self.hs = Some(hs);
            return Err(self.burn(PairingError::LengthViolation));
        }
        let n3 = hs.write_message(&[], &mut buf)?;
        let msg3 = buf[..n3].to_vec();
        self.handshake_hash.copy_from_slice(hs.get_handshake_hash());
        self.transport = Some(hs.into_transport_mode()?);
        self.sas = sas::sas_digits(&self.handshake_hash, SUITE_V1);
        self.phase = PhonePhase::AwaitingUser;
        let prompt = SasPrompt {
            digits: self.sas.clone(),
            peer_fingerprint: sas::key_fingerprint(&self.qr.ext_key),
        };
        Ok((msg3, prompt))
    }

    /// Seals the signed transport frame 1 (step 7). The shell encrypts
    /// the returned plaintext over the established Noise channel.
    pub fn frame1(&self, timestamp_ms: u64) -> Result<Vec<u8>, PairingError> {
        if self.phase != PhonePhase::AwaitingUser {
            return Err(PairingError::Phase);
        }
        let frame = frames::seal_frame1(
            &self.ident,
            SUITE_V1,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
            timestamp_ms,
        );
        Ok(frame.encode().to_vec())
    }

    /// The user confirmed. Builds the signed approval frame (step 9).
    pub fn on_user_confirmed(&mut self, now_ms: u64) -> Result<Vec<u8>, PairingError> {
        if self.phase != PhonePhase::AwaitingUser {
            return Err(PairingError::Phase);
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        let approval = frames::seal_approval(
            &self.ident,
            SUITE_V1,
            self.qr.ext_alg,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
            self.pairing_id.expose(),
            self.session_rid.expose(),
        );
        self.phase = PhonePhase::AwaitingAck {
            deadline_ms: (now_ms + self.limits.per_message_timeout_ms).min(self.expires_at_ms),
        };
        Ok(approval.encode().to_vec())
    }

    /// The ack arrived. Verifies it against the QR extension key and
    /// commits the phone pin (step 9).
    pub fn on_ack(&mut self, wire: &[u8], now_ms: u64) -> Result<PhonePin, PairingError> {
        let deadline = match self.phase {
            PhonePhase::AwaitingAck { deadline_ms } => deadline_ms,
            _ => return Err(PairingError::Phase),
        };
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        if now_ms > deadline {
            return Err(self.burn(PairingError::Timeout));
        }
        let ack = match AckFrame::decode(wire) {
            Ok(a) => a,
            Err(e) => return Err(self.burn(e)),
        };
        let verified = frames::open_ack(
            &ack,
            SUITE_V1,
            self.qr.ext_alg,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
            &self.ident.public_bytes(),
            self.pairing_id.expose(),
            self.session_rid.expose(),
        );
        if verified.is_err() {
            return Err(self.burn(PairingError::Signature));
        }
        let pin = PhonePin {
            ext_alg: self.qr.ext_alg,
            ext_key: self.qr.ext_key.clone(),
            pairing_id: self.pairing_id,
            session_rid: self.session_rid,
        };
        self.pin = Some(pin.clone());
        self.phase = PhonePhase::Paired;
        Ok(pin)
    }
}

// ---------------------------------------------------------------------------
// Extension (responder)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtensionPhase {
    AwaitingMsg1,
    AwaitingMsg3 { deadline_ms: u64 },
    AwaitingFrame1 { deadline_ms: u64 },
    AwaitingUser,
    Confirmed,
    Failed,
    Paired,
}

/// The extension side of the ceremony. It displays the QR, accepts
/// exactly one handshake per rid (first wins), and pins the phone only
/// through the SAS-confirmed, signature-checked flow.
pub struct ExtensionPairing {
    qr: QrPayload,
    ident: TetherIdentityKey,
    hs: Option<HandshakeState>,
    transport: Option<TransportState>,
    phone_ident: Option<[u8; ED25519_KEY_LEN]>,
    phone_static: [u8; 32],
    pairing_id: Option<PairingId>,
    session_rid: Option<SessionRid>,
    handshake_hash: [u8; 32],
    sas: String,
    limits: PairingLimits,
    attempts_left: u8,
    expires_at_ms: u64,
    phase: ExtensionPhase,
    pins: Option<ExtensionPins>,
    pending_approval: Option<ApprovalFrame>,
}

impl ExtensionPairing {
    /// Begins the ceremony with client-generated randomness and
    /// returns the QR payload to render (step 1).
    pub fn begin(
        rid: CeremonyRid,
        secret: TetherPairingSecret,
        relays: Vec<String>,
        ident: TetherIdentityKey,
        now_ms: u64,
    ) -> Result<(Self, QrPayload), PairingError> {
        let qr = QrPayload::new_ed25519(
            *rid.expose(),
            *secret.expose(),
            relays,
            ident.public_bytes(),
        );
        let limits = PairingLimits::default();
        let expires_at_ms = now_ms + limits.ceremony_ttl_ms;
        let pairing = Self {
            expires_at_ms,
            qr,
            ident,
            hs: None,
            transport: None,
            phone_ident: None,
            phone_static: [0u8; 32],
            pairing_id: None,
            session_rid: None,
            handshake_hash: [0u8; 32],
            sas: String::new(),
            limits,
            attempts_left: limits.attempts,
            phase: ExtensionPhase::AwaitingMsg1,
            pins: None,
            pending_approval: None,
        };
        let qr = pairing.qr.clone();
        Ok((pairing, qr))
    }

    pub fn attempts_left(&self) -> u8 {
        self.attempts_left
    }

    pub fn is_failed(&self) -> bool {
        self.phase == ExtensionPhase::Failed
    }

    pub fn is_paired(&self) -> bool {
        self.phase == ExtensionPhase::Paired
    }

    pub fn sas(&self) -> &str {
        &self.sas
    }

    /// The committed pins; present once the ack is sent.
    pub fn pins(&self) -> Option<&ExtensionPins> {
        self.pins.as_ref()
    }

    /// Mutable pin access for the shell to confirm the first NK
    /// session ([`ExtensionPins::confirm_session`]).
    pub fn pins_mut(&mut self) -> Option<&mut ExtensionPins> {
        self.pins.as_mut()
    }

    fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }

    fn fail(&mut self, err: PairingError) -> PairingError {
        self.phase = ExtensionPhase::Failed;
        err
    }

    fn burn(&mut self, err: PairingError) -> PairingError {
        if self.attempts_left <= 1 {
            self.phase = ExtensionPhase::Failed;
        } else {
            self.attempts_left -= 1;
        }
        err
    }

    fn handshake_expired(&self, now_ms: u64, deadline_ms: u64) -> Result<u64, PairingError> {
        if self.expired(now_ms) {
            return Err(PairingError::TtlExpired);
        }
        Ok(deadline_ms.min(self.expires_at_ms))
    }

    /// msg1 arrived. A fresh responder ephemeral is generated here, per
    /// step 4. A second connection on the same rid is rejected as an
    /// attempt (first wins).
    pub fn on_msg1(&mut self, wire: &[u8], now_ms: u64) -> Result<Vec<u8>, PairingError> {
        if self.phase != ExtensionPhase::AwaitingMsg1 {
            return Err(self.burn(PairingError::Phase));
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        let prologue = crate::params::pairing_prologue(SUITE_V1, &self.qr.rid, &self.qr.secret);
        let mut hs = extension_responder(&prologue)?;
        let mut buf = vec![0u8; 65535];
        let read = match hs.read_message(wire, &mut buf) {
            Ok(n) => n,
            Err(_) => return Err(self.burn(PairingError::LengthViolation)),
        };
        if read != 0 {
            return Err(self.burn(PairingError::LengthViolation));
        }
        let n2 = hs.write_message(&[], &mut buf)?;
        self.hs = Some(hs);
        self.expires_at_ms = now_ms + self.limits.ceremony_ttl_ms;
        self.phase = ExtensionPhase::AwaitingMsg3 {
            deadline_ms: (now_ms + self.limits.per_message_timeout_ms).min(self.expires_at_ms),
        };
        Ok(buf[..n2].to_vec())
    }

    /// msg3 arrived. Verifies the tag, learns the per-pairing phone
    /// static, and splits the transport (step 5/6).
    pub fn on_msg3(&mut self, wire: &[u8], now_ms: u64) -> Result<(), PairingError> {
        let deadline = match self.phase {
            ExtensionPhase::AwaitingMsg3 { deadline_ms } => deadline_ms,
            _ => return Err(PairingError::Phase),
        };
        self.handshake_expired(now_ms, deadline)?;
        if now_ms > deadline {
            return Err(self.burn(PairingError::Timeout));
        }
        let Some(mut hs) = self.hs.take() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; 65535];
        let read = match hs.read_message(wire, &mut buf) {
            Ok(n) => n,
            Err(_) => {
                self.hs = Some(hs);
                return Err(self.burn(PairingError::TagFailure));
            }
        };
        if read != 0 {
            self.hs = Some(hs);
            return Err(self.burn(PairingError::LengthViolation));
        }
        let static_bytes = hs
            .get_remote_static()
            .ok_or_else(|| self.fail(PairingError::Internal))?;
        self.phone_static.copy_from_slice(static_bytes);
        self.handshake_hash.copy_from_slice(hs.get_handshake_hash());
        self.transport = Some(hs.into_transport_mode()?);
        self.sas = sas::sas_digits(&self.handshake_hash, SUITE_V1);
        self.phase = ExtensionPhase::AwaitingFrame1 {
            deadline_ms: (now_ms + self.limits.per_message_timeout_ms).min(self.expires_at_ms),
        };
        Ok(())
    }

    /// Frame 1 arrived. Checks the exact shape, the timestamp skew, and
    /// the signature, then hands the SAS prompt to the UI (step 8).
    pub fn on_frame1(&mut self, wire: &[u8], now_ms: u64) -> Result<SasPrompt, PairingError> {
        let deadline = match self.phase {
            ExtensionPhase::AwaitingFrame1 { deadline_ms } => deadline_ms,
            _ => return Err(PairingError::Phase),
        };
        self.handshake_expired(now_ms, deadline)?;
        if now_ms > deadline {
            return Err(self.burn(PairingError::Timeout));
        }
        let frame = match Frame1::decode(wire) {
            Ok(f) => f,
            Err(e) => return Err(self.burn(e)),
        };
        let skew = self.limits.timestamp_skew_ms;
        if frame.timestamp_ms.abs_diff(now_ms) > skew {
            return Err(self.burn(PairingError::TimestampSkew));
        }
        let verified = frames::open_frame1(
            &frame,
            SUITE_V1,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
        );
        if verified.is_err() {
            return Err(self.burn(PairingError::Signature));
        }
        self.phone_ident = Some(frame.phone_ident);
        self.phase = ExtensionPhase::AwaitingUser;
        Ok(SasPrompt {
            digits: self.sas.clone(),
            peer_fingerprint: sas::key_fingerprint(&frame.phone_ident),
        })
    }

    /// The extension user confirmed its own SAS screen (step 9).
    /// Returns the ack bytes when a pending approval already verified.
    pub fn on_user_confirmed(&mut self, now_ms: u64) -> Result<Option<Vec<u8>>, PairingError> {
        if self.phase != ExtensionPhase::AwaitingUser {
            return Err(PairingError::Phase);
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        // Normative ordering: the ack goes out only after the
        // extension's own confirmation.
        if let Some(approval) = self.pending_approval.take() {
            return self.send_ack(approval, now_ms).map(Some);
        }
        self.phase = ExtensionPhase::Confirmed;
        Ok(None)
    }

    /// The approval frame arrived. Verifies it; the ack is sent only
    /// after the extension's own confirmation (step 9).
    pub fn on_approval(
        &mut self,
        wire: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, PairingError> {
        if !matches!(
            self.phase,
            ExtensionPhase::AwaitingUser | ExtensionPhase::Confirmed
        ) {
            return Err(PairingError::Phase);
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        let approval = match ApprovalFrame::decode(wire) {
            Ok(a) => a,
            Err(e) => return Err(self.burn(e)),
        };
        let verified = frames::open_approval(
            &approval,
            SUITE_V1,
            self.qr.ext_alg,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
        );
        if verified.is_err() {
            return Err(self.burn(PairingError::Signature));
        }
        if self.phase == ExtensionPhase::AwaitingUser {
            // Hold the ack until the extension confirms its own screen.
            self.pending_approval = Some(approval);
            return Ok(None);
        }
        self.send_ack(approval, now_ms).map(Some)
    }

    fn send_ack(&mut self, approval: ApprovalFrame, now_ms: u64) -> Result<Vec<u8>, PairingError> {
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        let phone_ident = self
            .phone_ident
            .ok_or_else(|| self.fail(PairingError::Internal))?;
        let ack = frames::seal_ack(
            &self.ident,
            SUITE_V1,
            EXT_ALG_ED25519,
            &self.handshake_hash,
            &self.qr.rid,
            &self.qr.ext_key,
            &phone_ident,
            &approval.pairing_id,
            &approval.session_rid,
        );
        self.pairing_id = Some(PairingId::new(approval.pairing_id));
        self.session_rid = Some(SessionRid::new(approval.session_rid));
        self.pins = Some(ExtensionPins {
            phone_ident,
            phone_static: self.phone_static,
            pairing_id: PairingId::new(approval.pairing_id),
            session_rid: SessionRid::new(approval.session_rid),
            confirmed: false,
            tentative_expires_ms: now_ms + TENTATIVE_PIN_TTL_MS,
        });
        self.phase = ExtensionPhase::Paired;
        Ok(ack.encode().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{CeremonyRid, TetherPairingSecret};

    fn qr(relays: Vec<String>) -> QrPayload {
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        QrPayload::new_ed25519([1u8; 16], [2u8; 16], relays, ext.public_bytes())
    }

    fn relay_list() -> Vec<String> {
        vec!["wss://relay.example/tether".to_string()]
    }

    #[test]
    fn begin_builds_the_rendered_qr() {
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (pairing, payload) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        assert_eq!(payload, qr(relay_list()));
        assert!(!pairing.is_paired());
        assert_eq!(pairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn phone_start_produces_a_32_byte_msg1() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (pairing, msg1) = PhonePairing::start(qr(relay_list()), phone, 1_000).unwrap();
        assert_eq!(msg1.len(), crate::handshake::MSG1_LEN);
        assert_eq!(pairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn wrong_phase_input_is_refused_without_burning_budget() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (mut pairing, _) = PhonePairing::start(qr(relay_list()), phone, 1_000).unwrap();
        assert_eq!(pairing.on_user_confirmed(1_100), Err(PairingError::Phase));
        assert_eq!(pairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn ttl_expiry_is_terminal_for_both_sides() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (mut pairing, _) = PhonePairing::start(qr(relay_list()), phone, 1_000).unwrap();
        assert_eq!(
            pairing.on_msg2(&[0u8; 48], 1_000 + CEREMONY_TTL_MS),
            Err(PairingError::TtlExpired)
        );
        assert!(pairing.is_failed());

        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (mut epairing, _) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        assert_eq!(
            epairing.on_msg1(&[0u8; 32], 1_000 + CEREMONY_TTL_MS),
            Err(PairingError::TtlExpired)
        );
        assert!(epairing.is_failed());
    }
}
