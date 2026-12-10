//! The pure pairing-ceremony state machines (certified pairing note
//! steps 3-10). No I/O lives here: methods take wire bytes and a
//! caller-supplied unix-epoch-millisecond `now_ms`, return outgoing
//! bytes or a [`PairingError`], and leave all relay/socket handling to
//! the client shells. The epoch domain is deliberate: frame-1
//! timestamps are unix-ms per the note, so TTL and skew share one
//! clock. The cost is that a backwards clock jump can extend the
//! 120 s TTL; it is bounded by the QR's single use.
//!
//! Signed transport frames (steps 7/9) ride the Noise channel through
//! [`PhonePairing::seal`] and [`ExtensionPairing::seal`] (and their
//! `open` counterparts), not in the clear. Every wire-visible failure
//! maps to the single generic `pairing_failed` outcome; the detailed
//! [`PairingError`] stays local.

use snow::{HandshakeState, TransportState};
use zeroize::Zeroizing;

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

/// The phone's committed pin after the ack arrives (step 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhonePin {
    pub ext_alg: u8,
    pub ext_key: Vec<u8>,
    pub pairing_id: PairingId,
    pub session_rid: SessionRid,
}

/// Lifecycle of the extension's committed pins (step 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinState {
    /// Awaiting the first successful NK session.
    Tentative,
    /// Confirmed by a first NK session.
    Final,
    /// Tentative past the 10-minute expiry with no session. Delete it
    /// and re-pair.
    Expired,
}

/// The extension's committed pins (step 9). Tentative until the first
/// NK session succeeds.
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
    /// The pin's lifecycle state at `now_ms`.
    pub fn state(&self, now_ms: u64) -> PinState {
        if self.confirmed {
            PinState::Final
        } else if now_ms >= self.tentative_expires_ms {
            PinState::Expired
        } else {
            PinState::Tentative
        }
    }

    /// Marks the pins final after the first NK session succeeds. An
    /// expired tentative pin is refused.
    pub fn confirm_session(&mut self, now_ms: u64) -> Result<(), PairingError> {
        if self.state(now_ms) == PinState::Expired {
            return Err(PairingError::Phase);
        }
        self.confirmed = true;
        Ok(())
    }
}

/// Cipher overhead slack (tag plus small-type fields) for transport
/// buffer sizing.
const OVERHEAD_SLACK: usize = 128;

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
    phone_static: Zeroizing<[u8; 32]>,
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
    /// Starts the ceremony with the caller-minted per-pairing Noise
    /// static (decision 4) and returns msg1. The private half is held
    /// zeroized-on-drop and serves the NK-responder role after
    /// pairing; there is no way to start without supplying it, so a
    /// pairing can never lose its session identity. Only Ed25519
    /// extension identities are supported in v1: a QR claiming P-256
    /// (`ext_alg` 2) is refused before any wire traffic.
    pub fn start_with_static(
        qr: QrPayload,
        ident: TetherIdentityKey,
        phone_static: &[u8; 32],
        now_ms: u64,
    ) -> Result<(Self, Vec<u8>), PairingError> {
        if qr.ext_alg != EXT_ALG_ED25519 {
            return Err(PairingError::Qr(crate::qr::QrError::UnsupportedExtAlg(
                qr.ext_alg as u64,
            )));
        }
        // Decoded QRs already carry a validated key; hand-built
        // payloads must not reach the ack path unchecked.
        if qr.ext_key.len() != ED25519_KEY_LEN {
            return Err(PairingError::Qr(crate::qr::QrError::KeyLengthMismatch));
        }
        let limits = PairingLimits::default();
        let expires_at_ms = now_ms.saturating_add(limits.ceremony_ttl_ms);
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
            phone_static: Zeroizing::new(*phone_static),
            pairing_id,
            session_rid,
            handshake_hash: [0u8; 32],
            sas: String::new(),
            limits,
            attempts_left: limits.attempts,
            expires_at_ms,
            phase: PhonePhase::AwaitingMsg2 {
                deadline_ms: now_ms.saturating_add(limits.per_message_timeout_ms),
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
            self.attempts_left = 0;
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
            // Re-arm like poll() so a late valid msg2 after one burn
            // still lands in a fresh window instead of burning again.
            let rearmed = now_ms.saturating_add(self.limits.per_message_timeout_ms);
            self.phase = PhonePhase::AwaitingMsg2 {
                deadline_ms: rearmed,
            };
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
        // A write or transport split failing after a verified read is
        // an internal fault: fail terminally instead of wedging the
        // state machine.
        let n3 = match hs.write_message(&[], &mut buf) {
            Ok(n) => n,
            Err(e) => return Err(self.fail(PairingError::Snow(e.to_string()))),
        };
        let msg3 = buf[..n3].to_vec();
        self.handshake_hash.copy_from_slice(hs.get_handshake_hash());
        self.transport = match hs.into_transport_mode() {
            Ok(t) => Some(t),
            Err(e) => return Err(self.fail(PairingError::Snow(e.to_string()))),
        };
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
        // The ack waits on a human confirming the extension's SAS
        // screen, so step 9 bounds it by the TTL, never by the
        // per-message timeout.
        self.phase = PhonePhase::AwaitingAck {
            deadline_ms: self.expires_at_ms,
        };
        Ok(approval.encode().to_vec())
    }

    /// The ack arrived. Verifies it against the QR extension key and
    /// commits the phone pin (step 9).
    pub fn on_ack(&mut self, wire: &[u8], now_ms: u64) -> Result<PhonePin, PairingError> {
        if !matches!(self.phase, PhonePhase::AwaitingAck { .. }) {
            return Err(PairingError::Phase);
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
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

    /// Applies time-driven transitions with no wire input. A msg2
    /// timeout burns budget (step 9: the phone counts msg2 timeouts);
    /// TTL expiry is terminal. Shells call this from their timers so a
    /// silent peer surfaces without a message arriving.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), PairingError> {
        if self.phase == PhonePhase::Failed {
            return Err(PairingError::Phase);
        }
        // Every live phase dies at the TTL; the deadline burn re-arms
        // so repeated timer ticks cost one attempt, not one per tick.
        if self.phase != PhonePhase::Paired && self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        if let PhonePhase::AwaitingMsg2 { deadline_ms } = self.phase
            && now_ms > deadline_ms
        {
            let rearmed = now_ms.saturating_add(self.limits.per_message_timeout_ms);
            if let PhonePhase::AwaitingMsg2 { deadline_ms } = &mut self.phase {
                *deadline_ms = rearmed;
            }
            return Err(self.burn(PairingError::Timeout));
        }
        Ok(())
    }

    /// Seals application bytes over the established Noise transport
    /// (step 10 sessions). Signed transport frames ride this channel;
    /// the shell sends the returned bytes to the relay. Valid after
    /// [`Self::on_msg2`] split the transport.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let Some(t) = self.transport.as_mut() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; plaintext.len() + OVERHEAD_SLACK];
        let n = t
            .write_message(plaintext, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Opens one sealed transport message. Valid after
    /// [`Self::on_msg2`].
    pub fn open(&mut self, wire: &[u8]) -> Result<Vec<u8>, PairingError> {
        let Some(t) = self.transport.as_mut() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; wire.len() + OVERHEAD_SLACK];
        let n = t
            .read_message(wire, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// The per-pairing static the sessions after this pairing must
    /// answer with (the extension pinned its public half from msg3).
    pub fn session_static(&self) -> &[u8; 32] {
        &self.phone_static
    }

    /// Deletes the ceremony transport state (step 10): call after the
    /// ack is handled; production sessions run over fresh NK
    /// transports from [`crate::session`], never this one. Refused
    /// before a terminal phase so a mid-handshake call cannot wedge
    /// the state machine with the phase still live.
    pub fn finish(&mut self) -> Result<(), PairingError> {
        if !matches!(self.phase, PhonePhase::Paired | PhonePhase::Failed) {
            return Err(PairingError::Phase);
        }
        self.hs = None;
        self.transport = None;
        Ok(())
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
        let expires_at_ms = now_ms.saturating_add(limits.ceremony_ttl_ms);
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
            self.attempts_left = 0;
            self.phase = ExtensionPhase::Failed;
        } else {
            self.attempts_left -= 1;
        }
        err
    }

    fn handshake_expired(&mut self, now_ms: u64, deadline_ms: u64) -> Result<u64, PairingError> {
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        Ok(deadline_ms.min(self.expires_at_ms))
    }

    /// msg1 arrived. A fresh responder ephemeral is generated here, per
    /// step 4. A second connection on the same rid is rejected as an
    /// attempt (first wins).
    pub fn on_msg1(&mut self, wire: &[u8], now_ms: u64) -> Result<Vec<u8>, PairingError> {
        // Terminal phases absorb stray msg1s without a burn: replaying
        // a captured msg1 at a paired or failed ceremony must not flip
        // Paired to Failed or drain the squat budget.
        if matches!(self.phase, ExtensionPhase::Paired | ExtensionPhase::Failed) {
            return Err(PairingError::Phase);
        }
        if self.phase != ExtensionPhase::AwaitingMsg1 {
            return Err(self.burn(PairingError::Phase));
        }
        if self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        let prologue = crate::params::pairing_prologue(SUITE_V1, &self.qr.rid, &self.qr.secret);
        let mut hs = match extension_responder(&prologue) {
            Ok(h) => h,
            Err(e) => return Err(self.fail(PairingError::Snow(e.to_string()))),
        };
        let mut buf = vec![0u8; 65535];
        let read = match hs.read_message(wire, &mut buf) {
            Ok(n) => n,
            Err(_) => return Err(self.burn(PairingError::LengthViolation)),
        };
        if read != 0 {
            return Err(self.burn(PairingError::LengthViolation));
        }
        let n2 = match hs.write_message(&[], &mut buf) {
            Ok(n) => n,
            Err(e) => return Err(self.fail(PairingError::Snow(e.to_string()))),
        };
        self.hs = Some(hs);
        // The TTL clock started at QR display; step 8 has no timer
        // extension, so msg1 arrival never resets it.
        self.phase = ExtensionPhase::AwaitingMsg3 {
            deadline_ms: now_ms.saturating_add(self.limits.per_message_timeout_ms),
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
            // Message timeouts are terminal for the extension: step 9
            // counts only msg3 tag failures, exact-length violations,
            // and frame-1 signature failures in its budget. The shell
            // withdraws the relay registration on the failure.
            return Err(self.fail(PairingError::Timeout));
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
        self.transport = match hs.into_transport_mode() {
            Ok(t) => Some(t),
            Err(e) => return Err(self.fail(PairingError::Snow(e.to_string()))),
        };
        self.sas = sas::sas_digits(&self.handshake_hash, SUITE_V1);
        self.phase = ExtensionPhase::AwaitingFrame1 {
            deadline_ms: now_ms.saturating_add(self.limits.per_message_timeout_ms),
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
            // Terminal, not a budget burn: see on_msg3.
            return Err(self.fail(PairingError::Timeout));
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
        // The approval names a phone identity; bind it to the key
        // frame 1 verified before trusting its pairing/session ids.
        match self.phone_ident {
            Some(ident) if ident == approval.phone_ident => {}
            _ => return Err(self.burn(PairingError::Signature)),
        }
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
            tentative_expires_ms: now_ms.saturating_add(TENTATIVE_PIN_TTL_MS),
        });
        self.phase = ExtensionPhase::Paired;
        Ok(ack.encode().to_vec())
    }

    /// Applies time-driven transitions with no wire input. The
    /// extension's message deadlines are terminal without burning
    /// budget (step 9); TTL expiry is terminal. Shells call this from
    /// their timers so a silent peer frees the relay registration.
    pub fn poll(&mut self, now_ms: u64) -> Result<(), PairingError> {
        if self.phase == ExtensionPhase::Failed {
            return Err(PairingError::Phase);
        }
        // Every live phase dies at the TTL (unscanned QR, an
        // unconfirmed SAS screen): the relay registration frees from a
        // timer, not only from wire traffic.
        if self.phase != ExtensionPhase::Paired && self.expired(now_ms) {
            return Err(self.fail(PairingError::TtlExpired));
        }
        if let ExtensionPhase::AwaitingMsg3 { deadline_ms }
        | ExtensionPhase::AwaitingFrame1 { deadline_ms } = self.phase
            && now_ms > deadline_ms
        {
            return Err(self.fail(PairingError::Timeout));
        }
        Ok(())
    }

    /// Seals application bytes over the established Noise transport
    /// (step 10 sessions). Signed transport frames ride this channel;
    /// the shell sends the returned bytes to the relay. Valid after
    /// [`Self::on_msg3`] split the transport.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let Some(t) = self.transport.as_mut() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; plaintext.len() + OVERHEAD_SLACK];
        let n = t
            .write_message(plaintext, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Opens one sealed transport message. Valid after
    /// [`Self::on_msg3`].
    pub fn open(&mut self, wire: &[u8]) -> Result<Vec<u8>, PairingError> {
        let Some(t) = self.transport.as_mut() else {
            return Err(PairingError::Phase);
        };
        let mut buf = vec![0u8; wire.len() + OVERHEAD_SLACK];
        let n = t
            .read_message(wire, &mut buf)
            .map_err(|e| PairingError::Snow(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Deletes the ceremony transport state (step 10): call after the
    /// ack is sent; production sessions run over fresh NK transports
    /// from [`crate::session`], never this one. Refused before a
    /// terminal phase so a mid-handshake call cannot wedge the state
    /// machine with the phase still live.
    pub fn finish(&mut self) -> Result<(), PairingError> {
        if !matches!(self.phase, ExtensionPhase::Paired | ExtensionPhase::Failed) {
            return Err(PairingError::Phase);
        }
        self.hs = None;
        self.transport = None;
        Ok(())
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
        let (pairing, msg1) =
            PhonePairing::start_with_static(qr(relay_list()), phone, &[9u8; 32], 1_000).unwrap();
        assert_eq!(msg1.len(), crate::handshake::MSG1_LEN);
        assert_eq!(pairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn hand_built_qr_with_wrong_key_length_is_refused_at_start() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let mut bad = qr(relay_list());
        bad.ext_key = vec![0u8; 31];
        let err = PhonePairing::start_with_static(bad, phone, &[9u8; 32], 1_000);
        assert_eq!(
            err.err(),
            Some(PairingError::Qr(crate::qr::QrError::KeyLengthMismatch))
        );
    }

    #[test]
    fn p256_qr_is_refused_before_any_wire_traffic() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        // A 65-byte P-256 identity key (ext_alg 2) encodes fine but the
        // phone core refuses it: v1 supports Ed25519 only.
        let p256_qr = QrPayload {
            ext_alg: crate::params::EXT_ALG_P256,
            ext_key: vec![4u8; crate::params::P256_KEY_LEN],
            ..qr(relay_list())
        };
        let _ = ext;
        let err = PhonePairing::start_with_static(p256_qr, phone, &[9u8; 32], 1_000);
        assert_eq!(
            err.err(),
            Some(PairingError::Qr(crate::qr::QrError::UnsupportedExtAlg(
                crate::params::EXT_ALG_P256 as u64
            )))
        );
    }

    #[test]
    fn wrong_phase_input_is_refused_without_burning_budget() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (mut pairing, _) =
            PhonePairing::start_with_static(qr(relay_list()), phone, &[9u8; 32], 1_000).unwrap();
        assert_eq!(pairing.on_user_confirmed(1_100), Err(PairingError::Phase));
        assert_eq!(pairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn msg1_does_not_extend_the_ttl() {
        // B1 regression: a relay with a photographed QR must not gain a
        // fresh 120 s window by delaying msg1.
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (mut pairing, _) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        let msg1 = [0u8; 32];
        // msg1 at +100 s is accepted (inside the TTL); the old code
        // reset the clock there, so a later deadline check near the
        // original expiry would have passed under the old semantics.
        let msg2 = pairing.on_msg1(&msg1, 1_000 + 100_000).unwrap();
        let _ = msg2;
        assert_eq!(
            pairing.poll(1_000 + 125_000),
            Err(PairingError::TtlExpired),
            "the TTL runs from the QR display, not from msg1"
        );
        assert!(pairing.is_failed());
    }

    #[test]
    fn replayed_msg1_after_pairing_is_absorbed() {
        // N1 regression: a relay replaying a captured msg1 at a paired
        // ceremony must not flip Paired to Failed or drain the budget.
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (mut pairing, _) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        let msg1 = [0u8; 32];
        pairing.on_msg1(&msg1, 1_100).unwrap();
        pairing.attempts_left = 1;
        pairing.phase = ExtensionPhase::Paired;
        pairing.pins = Some(ExtensionPins {
            phone_ident: [0u8; ED25519_KEY_LEN],
            phone_static: [0u8; 32],
            pairing_id: PairingId::new([5u8; 16]),
            session_rid: SessionRid::new([6u8; 16]),
            confirmed: false,
            tentative_expires_ms: 10_000,
        });
        for _ in 0..3 {
            assert_eq!(pairing.on_msg1(&msg1, 2_000), Err(PairingError::Phase));
        }
        assert!(pairing.is_paired());
        assert_eq!(pairing.attempts_left(), 1);
    }

    #[test]
    fn grind_harness_bites_small_modulus_positive_control() {
        // The production SAS space (10^12) makes a positive grind
        // match untestable; this control reruns the fake-responder
        // harness against a 100-value modulus. With 2000 draws the
        // chance of no match on a correct harness is about e^-20, so a
        // match proves the harness, SAS derivation, and compare logic
        // actually bite.
        let target_qr = qr(relay_list());
        let attacker_prologue = crate::params::pairing_prologue(SUITE_V1, &[1u8; 16], &[2u8; 16]);
        let fake_hash_of = |i: u64| -> [u8; 32] {
            let (mut phone, msg1) = PhonePairing::start_with_static(
                target_qr.clone(),
                TetherIdentityKey::from_seed([9u8; 32]),
                &[50u8; 32],
                2_000 + i,
            )
            .unwrap();
            let mut hs = crate::handshake::extension_responder(&attacker_prologue).unwrap();
            let mut buf = vec![0u8; 65535];
            hs.read_message(&msg1, &mut buf).unwrap();
            let m2 = hs.write_message(&[], &mut buf).unwrap();
            let fake_msg2 = buf[..m2].to_vec();
            let (msg3, _) = phone.on_msg2(&fake_msg2, 2_000 + i + 10).unwrap();
            hs.read_message(&msg3, &mut buf).unwrap();
            hs.get_handshake_hash()
                .try_into()
                .expect("blake2s hash is 32 bytes")
        };
        let target = sas::sas_digits_with_modulus(&fake_hash_of(0), SUITE_V1, 100);
        let mut matched = 0usize;
        for i in 1..2_000u64 {
            let hash = fake_hash_of(i);
            if sas::sas_digits_with_modulus(&hash, SUITE_V1, 100) == target {
                matched += 1;
            }
        }
        assert!(matched >= 1, "positive control must find a match");
    }

    #[test]
    fn poll_kills_the_unscanned_qr_at_the_ttl() {
        // N2 regression: an unscanned QR dies at the TTL from a timer,
        // not only on wire arrival.
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (mut pairing, _) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        assert_eq!(
            pairing.poll(1_000 + CEREMONY_TTL_MS),
            Err(PairingError::TtlExpired)
        );
        assert!(pairing.is_failed());
    }

    #[test]
    fn phone_poll_burns_a_msg2_timeout_and_ext_poll_is_terminal() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (mut phone_pairing, _) =
            PhonePairing::start_with_static(qr(relay_list()), phone, &[9u8; 32], 1_000).unwrap();
        phone_pairing
            .poll(1_000 + PER_MESSAGE_TIMEOUT_MS + 1)
            .unwrap_err();
        assert_eq!(phone_pairing.attempts_left(), ATTEMPT_BUDGET - 1);

        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let (mut epairing, _) = ExtensionPairing::begin(
            CeremonyRid::new([1u8; 16]),
            TetherPairingSecret::new([2u8; 16]),
            relay_list(),
            ext,
            1_000,
        )
        .unwrap();
        let msg1 = [0u8; 32];
        epairing.on_msg1(&msg1, 1_100).unwrap();
        // The extension's message timeout is terminal without burning.
        assert_eq!(
            epairing.poll(1_100 + PER_MESSAGE_TIMEOUT_MS + 1),
            Err(PairingError::Timeout)
        );
        assert!(epairing.is_failed());
        assert_eq!(epairing.attempts_left(), ATTEMPT_BUDGET);
    }

    #[test]
    fn ttl_expiry_is_terminal_for_both_sides() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let (mut pairing, _) =
            PhonePairing::start_with_static(qr(relay_list()), phone, &[9u8; 32], 1_000).unwrap();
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
