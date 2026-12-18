//! Phone-side tether pairing surface for the Android driver. The
//! ceremony and NK sessions run here in Rust; Kotlin only shuttles
//! relay frames and renders the SAS screen (no protocol logic crosses
//! the FFI). Every fault maps to [`TetherError::Failed`] with a short
//! reason - the ceremony's own failure taxonomy never crosses the
//! boundary, mirroring the extension's generic pairing_failed.

use std::sync::{Arc, Mutex};

use baluard_tether::ceremony::PhonePairing;
use baluard_tether::params::{SUITE_V1, session_prologue};
use baluard_tether::request::{
    GateDecision, REQUEST_MAX_BYTES, RequestGate, RequestStatus, decode_request, encode_reply,
};
use baluard_tether::session::ReplayCache;
use baluard_tether::{PhoneSession, QrPayload, TetherIdentityKey};

/// Record returned by [`MobileTether::begin`].
#[derive(uniffi::Record)]
pub struct MobileTetherBegin {
    /// msg1 to send over the relay (the phone speaks first).
    pub msg1: Vec<u8>,
    /// Relay endpoints from the QR; the shell dials relays[0].
    pub relays: Vec<String>,
    /// The ceremony rid, standard base64; the shell joins
    /// <relay>/p/<rid base64url-nopad>.
    pub rid_b64: String,
}

/// SAS plus peer fingerprint for the confirmation screen.
#[derive(uniffi::Record)]
pub struct MobileTetherSas {
    /// msg3 to send over the relay.
    pub msg3: Vec<u8>,
    pub sas: String,
    pub fingerprint: String,
}

/// The committed pin (the extension's identity plus session ids).
#[derive(uniffi::Record, Clone)]
pub struct MobileTetherPin {
    pub ext_alg: u8,
    pub ext_key: Vec<u8>,
    /// base64url of the 16-byte pairing id (the session prologue uses
    /// the raw bytes).
    pub pairing_id_b64: String,
    pub session_rid_b64: String,
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum TetherError {
    #[error("tether failed: {reason}")]
    Failed { reason: String },
}

fn failed(reason: impl Into<String>) -> TetherError {
    TetherError::Failed {
        reason: reason.into(),
    }
}

/// Stable short reason tags for the UI log. Internal noise/ceremony
/// error text stays inside the boundary.
fn short_reason(e: &baluard_tether::PairingError) -> String {
    use baluard_tether::PairingError as E;
    match e {
        E::Phase => "phase".into(),
        E::Timeout => "timeout".into(),
        E::TagFailure => "tag".into(),
        E::LengthViolation => "length".into(),
        E::Signature => "signature".into(),
        E::Replay => "replay".into(),
        E::TimestampSkew => "skew".into(),
        E::TtlExpired => "ttl".into(),
        E::Qr(qr) => format!("qr:{qr}"),
        E::Snow(_) => "snow".into(),
        E::Internal => "internal".into(),
    }
}

struct TetherState {
    pairing: Option<PhonePairing>,
    session: Option<PhoneSession>,
    session_static: Option<[u8; 32]>,
    pin: Option<MobileTetherPin>,
    /// Seen msg1 ephemerals shared by every responder session of this
    /// pairing (ADR item 3; a fresh session must not lose the cache).
    replay_cache: ReplayCache,
    /// Request gate: single-use ids, bounded pending slots,
    /// default-deny until the consent surface lands (decision 5b
    /// step 1).
    gate: RequestGate,
}

fn fresh_replay_cache() -> ReplayCache {
    std::sync::Arc::new(std::sync::Mutex::new(Vec::new()))
}

/// One phone-side tether pairing. Create a fresh instance per
/// ceremony; keep it for the post-pairing sessions (the per-pairing
/// Noise static lives here).
#[derive(uniffi::Object)]
pub struct MobileTether {
    st: Mutex<TetherState>,
}

#[uniffi::export]
impl MobileTether {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            st: Mutex::new(TetherState {
                pairing: None,
                session: None,
                session_static: None,
                pin: None,
                replay_cache: fresh_replay_cache(),
                gate: RequestGate::default(),
            }),
        })
    }

    /// Rebuilds a paired object from the persisted pin (process
    /// restart path): sessions work again, the ceremony does not.
    #[uniffi::constructor]
    pub fn resume(
        session_static_b64: String,
        pairing_id_b64: String,
        session_rid_b64: String,
        ext_alg: u8,
        ext_key: Vec<u8>,
    ) -> Result<Arc<Self>, TetherError> {
        let session_static: [u8; 32] = b64_bytes_32(&session_static_b64)?;
        b64_bytes(&pairing_id_b64)?;
        b64_bytes(&session_rid_b64)?;
        Ok(Arc::new(Self {
            st: Mutex::new(TetherState {
                pairing: None,
                session: None,
                session_static: Some(session_static),
                pin: Some(MobileTetherPin {
                    ext_alg,
                    ext_key,
                    pairing_id_b64,
                    session_rid_b64,
                }),
                replay_cache: fresh_replay_cache(),
                gate: RequestGate::default(),
            }),
        }))
    }

    /// Decodes the scanned QR and starts the ceremony; returns msg1
    /// for the relay. The per-pairing Noise static and identity are
    /// generated here.
    pub fn begin(&self, qr_bytes: Vec<u8>, now_ms: u64) -> Result<MobileTetherBegin, TetherError> {
        let qr = QrPayload::decode(&qr_bytes).map_err(|e| failed(format!("qr:{e}")))?;
        let static_seed = baluard_tether::random_bytes(32).map_err(|e| failed(e.to_string()))?;
        let static_seed: [u8; 32] = static_seed.try_into().map_err(|_| failed("rng"))?;
        let ident_seed = baluard_tether::random_bytes(32).map_err(|e| failed(e.to_string()))?;
        let ident_seed: [u8; 32] = ident_seed.try_into().map_err(|_| failed("rng"))?;
        let ident = TetherIdentityKey::from_seed(ident_seed);
        let relays = qr.relays.clone();
        let rid_b64 = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(qr.rid)
        };
        let (pairing, msg1) = PhonePairing::start_with_static(qr, ident, &static_seed, now_ms)
            .map_err(|e| failed(short_reason(&e)))?;
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.pairing = Some(pairing);
        st.session = None;
        st.session_static = None;
        st.pin = None;
        Ok(MobileTetherBegin {
            msg1,
            relays,
            rid_b64,
        })
    }

    /// Consumes the extension's msg2; returns msg3 plus the SAS data
    /// to render.
    pub fn on_msg2(&self, msg2: Vec<u8>, now_ms: u64) -> Result<MobileTetherSas, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
        let (msg3, prompt) = pairing
            .on_msg2(&msg2, now_ms)
            .map_err(|e| failed(short_reason(&e)))?;
        Ok(MobileTetherSas {
            msg3,
            sas: prompt.digits,
            fingerprint: prompt.peer_fingerprint,
        })
    }

    /// The signed frame-1 to send over the relay (call once the SAS
    /// screen is up; the extension needs it to show its side).
    pub fn frame1(&self, now_ms: u64) -> Result<Vec<u8>, TetherError> {
        let st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_ref().ok_or_else(|| failed("phase"))?;
        pairing.frame1(now_ms).map_err(|e| failed(short_reason(&e)))
    }

    /// User accepted the SAS; returns the signed approval frame.
    pub fn confirm(&self, now_ms: u64) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
        pairing
            .on_user_confirmed(now_ms)
            .map_err(|e| failed(short_reason(&e)))
    }

    /// The extension's ack arrived; commits the pin and arms the
    /// session phase.
    pub fn on_ack(&self, ack: Vec<u8>, now_ms: u64) -> Result<MobileTetherPin, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        use base64::Engine as _;

        let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
        let record = {
            let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
            let pin = pairing
                .on_ack(&ack, now_ms)
                .map_err(|e| failed(short_reason(&e)))?;
            st.session_static = Some(*pairing.session_static());
            MobileTetherPin {
                ext_alg: pin.ext_alg,
                ext_key: pin.ext_key.clone(),
                pairing_id_b64: b64(pin.pairing_id.expose()),
                session_rid_b64: b64(pin.session_rid.expose()),
            }
        };
        st.pin = Some(record.clone());
        if let Some(pairing) = st.pairing.as_mut() {
            pairing.finish().map_err(|e| failed(short_reason(&e)))?;
        }
        Ok(record)
    }

    /// The phone's per-pairing Noise static, url-safe base64. Kept
    /// off the [MobileTetherPin] record so a generated toString can
    /// never print it; the phone persists this privately (app-internal
    /// prefs) so sessions survive a process restart.
    pub fn session_static_b64(&self) -> Result<String, TetherError> {
        let st = self.st.lock().map_err(|_| failed("lock"))?;
        use base64::Engine as _;

        st.session_static
            .map(|s| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s))
            .ok_or_else(|| failed("phase"))
    }

    /// Time-driven transitions; call from a timer.
    pub fn poll(&self, now_ms: u64) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
        pairing.poll(now_ms).map_err(|e| failed(short_reason(&e)))
    }

    /// Whether the pin committed (paired).
    pub fn is_paired(&self) -> bool {
        self.st.lock().map(|s| s.pin.is_some()).unwrap_or(false)
    }

    /// Answers one extension session handshake with msg2. Each call
    /// arms a fresh responder from the per-pairing static, so every
    /// Test-connection click and every retried handshake works, and a
    /// junk msg1 cannot wedge later sessions. The replay cache is
    /// pairing-wide, so a replayed msg1 is refused on any session.
    pub fn session_answer(&self, msg1: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pin = st.pin.as_ref().ok_or_else(|| failed("phase"))?;
        let static_key = st.session_static.as_ref().ok_or_else(|| failed("phase"))?;
        let pairing_id: [u8; 16] = b64_bytes(&pin.pairing_id_b64)?;
        let session_rid: [u8; 16] = b64_bytes(&pin.session_rid_b64)?;
        let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
        let mut session = PhoneSession::new(static_key, &prologue, st.replay_cache.clone())
            .map_err(|e| failed(short_reason(&e)))?;
        let msg2 = session
            .answer(&msg1, now_ms)
            .map_err(|e| failed(short_reason(&e)))?;
        st.session = Some(session);
        Ok(msg2)
    }

    /// Verifies the extension's signed transport frame 1 (ADR item 3).
    /// Until this succeeds the session refuses every application frame;
    /// any failure poisons the session and the shell closes the room.
    pub fn session_frame1(&self, frame: Vec<u8>, now_ms: u64) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let (ext_alg, ext_key) = match st.pin.as_ref() {
            Some(p) => (p.ext_alg, p.ext_key.clone()),
            None => return Err(failed("phase")),
        };
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .verify_frame1(&frame, now_ms, ext_alg, &ext_key)
            .map_err(|e| failed(short_reason(&e)))
    }

    /// Handles one decrypted application frame: the extension's ping
    /// gets its pong, every other plaintext is a tether request that
    /// the gate answers with a sealed status reply (decision 5b
    /// step 1 default-deny; no vault path exists on this surface).
    /// Returns the sealed bytes to put on the relay.
    pub fn session_request(&self, plaintext: Vec<u8>, now_ms: u64) -> Result<Vec<u8>, TetherError> {
        // The ping contract predates the envelope: echo the ts.
        if plaintext.starts_with(b"{")
            && let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&plaintext)
            && msg.get("t").and_then(|t| t.as_str()) == Some("ping")
        {
            let ts = msg.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
            let pong = format!(r#"{{"t":"pong","ts":{ts}}}"#);
            return self.session_seal(pong.into_bytes());
        }
        if plaintext.len() > REQUEST_MAX_BYTES {
            let id = [0u8; 16];
            let reply = encode_reply(&id, RequestStatus::Bad);
            return self.session_seal(reply);
        }
        let (id, status) = match decode_request(&plaintext) {
            Ok(req) => {
                let decision = self
                    .st
                    .lock()
                    .map_err(|_| failed("lock"))?
                    .gate
                    .admit(&req, now_ms);
                let st = match decision {
                    GateDecision::Reject(status) => status,
                    // Unreachable in wave 1 (the gate takes no
                    // pending slot while consent is inactive); step 3
                    // replaces this arm with the prompt flow.
                    GateDecision::NeedConsent { .. } => RequestStatus::Blocked,
                };
                (req.id, st)
            }
            Err(_) => ([0u8; 16], RequestStatus::Bad),
        };
        let reply = encode_reply(&id, status);
        self.session_seal(reply)
    }

    /// Seals one application frame for the extension.
    pub fn session_seal(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .seal(&plaintext)
            .map_err(|e| failed(short_reason(&e)))
    }

    /// Opens one sealed frame from the extension.
    pub fn session_open(&self, frame: Vec<u8>) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .open(&frame)
            .map_err(|e| failed(short_reason(&e)))
    }
}

fn b64_bytes(s: &str) -> Result<[u8; 16], TetherError> {
    use base64::Engine as _;

    let v = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| failed(format!("b64:{e}")))?;
    v.try_into().map_err(|_| failed("b64 len"))
}

fn b64_bytes_32(s: &str) -> Result<[u8; 32], TetherError> {
    use base64::Engine as _;

    let v = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|e| failed(format!("b64:{e}")))?;
    v.try_into().map_err(|_| failed("b64 len"))
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use baluard_tether::ceremony::ExtensionPairing;
    use baluard_tether::params::{SUITE_V1, session_prologue};
    use baluard_tether::session_initiator;
    use baluard_tether::{CeremonyRid, TetherPairingSecret};
    use base64::Engine as _;

    /// Real unix-ms scale so the session msg1 skew checks hold.
    const SESSION_NOW: u64 = 1_800_000_000_000;

    /// Drives the extension side to a verified session: msg1 out, msg2
    /// back, signed frame 1 to the phone. Returns the extension
    /// transport ready for application frames.
    fn ext_open_session(
        phone: &MobileTether,
        ext: &mut ExtensionPairing,
        pin: &MobileTetherPin,
        ext_ident: &TetherIdentityKey,
    ) -> snow::TransportState {
        let (hs, msg1) = ext_session_msg1(ext, pin);
        let msg2 = phone.session_answer(msg1, SESSION_NOW).unwrap();
        let (mut transport, hash, nonce) =
            baluard_tether::session::complete_initiator_ext(hs, &msg2).unwrap();
        let sig = ext_ident.sign(&baluard_tether::params::session_frame1_sig_input(
            SUITE_V1,
            &hash,
            baluard_tether::params::ROLE_EXTENSION,
        ));
        let mut frame = [0u8; baluard_tether::params::SESSION_FRAME1_LEN];
        frame[..32].copy_from_slice(&nonce);
        frame[32..].copy_from_slice(&sig);
        let mut sealed = vec![0u8; 256];
        let n = transport.write_message(&frame, &mut sealed).unwrap();
        phone
            .session_frame1(sealed[..n].to_vec(), SESSION_NOW + 100)
            .unwrap();
        transport
    }

    #[test]
    fn phone_object_pairs_and_sessions_against_an_extension() {
        let (phone, mut ext, pin, ext_ident) = paired_pair();

        // NK session over the phone's per-pairing static, exactly the
        // relay choreography the shells drive: msg1 out, msg2 back,
        // signed frame 1, then application frames.
        let mut ext_transport = ext_open_session(&phone, &mut ext, &pin, &ext_ident);

        let mut sealed = vec![0u8; 128];
        let n = ext_transport.write_message(b"ping", &mut sealed).unwrap();
        let opened = phone.session_open(sealed[..n].to_vec()).unwrap();
        assert_eq!(opened, b"ping");
        let pong = phone.session_seal(b"pong".to_vec()).unwrap();
        let mut buf = vec![0u8; 128];
        let n = ext_transport.read_message(&pong, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");
    }

    #[test]
    fn session_request_answers_ping_and_denies_the_rest() {
        let (phone, mut ext, pin, ext_ident) = paired_pair();
        let mut ext_transport = ext_open_session(&phone, &mut ext, &pin, &ext_ident);

        // The ping contract rides the same surface: the phone seals
        // the pong, the extension opens it.
        let pong = phone
            .session_request(br#"{"t":"ping","ts":42}"#.to_vec(), SESSION_NOW)
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = ext_transport.read_message(&pong, &mut buf).unwrap();
        assert_eq!(&buf[..n], br#"{"t":"pong","ts":42}"#);

        // A default-deny request gets a sealed status reply whose id
        // echoes the request's.
        let mut wire = Vec::new();
        {
            use baluard_tether::cbor::{write_bytes, write_map_header, write_text, write_uint};
            write_map_header(&mut wire, 6);
            write_text(&mut wire, "t");
            write_text(&mut wire, "req");
            write_text(&mut wire, "v");
            write_uint(&mut wire, 1);
            write_text(&mut wire, "id");
            write_bytes(&mut wire, &[0xAB; 16]);
            write_text(&mut wire, "ts_ms");
            write_uint(&mut wire, SESSION_NOW - 1_000);
            write_text(&mut wire, "action");
            write_text(&mut wire, "vault.get");
            write_text(&mut wire, "deadline_ms");
            write_uint(&mut wire, 10_000);
        }
        let reply = phone.session_request(wire, SESSION_NOW).unwrap();
        let n = ext_transport.read_message(&reply, &mut buf).unwrap();
        let decoded = baluard_tether::request::decode_reply_status(&buf[..n]).unwrap();
        assert_eq!(
            decoded,
            (
                [0xABu8; 16],
                baluard_tether::request::RequestStatus::Blocked
            )
        );
    }

    #[test]
    fn phone_object_refuses_work_outside_the_ceremony() {
        let phone = MobileTether::new();
        assert!(phone.frame1(1).is_err());
        assert!(phone.poll(1).is_err());
        assert!(phone.session_seal(vec![1]).is_err());
        assert!(!phone.is_paired());
    }

    /// Drives the full ceremony and returns (phone, ext, pin, the
    /// extension identity used, for session frame-1 signing).
    fn paired_pair() -> (
        std::sync::Arc<MobileTether>,
        ExtensionPairing,
        MobileTetherPin,
        TetherIdentityKey,
    ) {
        let ext_ident = TetherIdentityKey::from_seed(std::array::from_fn(|i| (i * 7) as u8));
        let (mut ext, qr) = ExtensionPairing::begin(
            CeremonyRid::new([0x11; 16]),
            TetherPairingSecret::new([0x22; 16]),
            vec!["wss://relay.example.invalid".into()],
            ext_ident.clone(),
            1_000,
        )
        .unwrap();
        let qr_bytes = qr.encode().unwrap();
        let phone = MobileTether::new();
        let begin = phone.begin(qr_bytes, 1_100).unwrap();
        let msg2 = ext.on_msg1(&begin.msg1, 1_200).unwrap();
        let sas = phone.on_msg2(msg2, 1_300).unwrap();
        ext.on_msg3(&sas.msg3, 1_400).unwrap();
        let f1 = phone.frame1(1_450).unwrap();
        ext.on_frame1(&f1, 1_500).unwrap();
        let approval = phone.confirm(1_600).unwrap();
        assert!(ext.on_approval(&approval, 1_650).unwrap().is_none());
        let ack = ext.on_user_confirmed(1_700).unwrap().unwrap();
        let pin = phone.on_ack(ack, 1_800).unwrap();
        (phone, ext, pin, ext_ident)
    }

    fn ext_session_msg1(
        ext: &ExtensionPairing,
        pin: &MobileTetherPin,
    ) -> (snow::HandshakeState, Vec<u8>) {
        let pins = ext.pins().expect("extension pins committed");
        let pairing_id: [u8; 16] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&pin.pairing_id_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let session_rid: [u8; 16] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&pin.session_rid_b64)
            .unwrap()
            .try_into()
            .unwrap();
        let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
        session_initiator(&pins.phone_static, &prologue, SESSION_NOW).unwrap()
    }

    /// R5/B2: a second session handshake must work, and a junk msg1
    /// must not wedge the phone (the old code built the responder
    /// once, so one bad frame killed sessions forever).
    #[test]
    fn phone_answers_multiple_session_handshakes_and_survives_junk() {
        let (phone, mut ext, pin, ext_ident) = paired_pair();

        // First session: normal ping/pong.
        let mut ext_transport = ext_open_session(&phone, &mut ext, &pin, &ext_ident);
        let mut sealed = vec![0u8; 128];
        let n = ext_transport.write_message(b"ping", &mut sealed).unwrap();
        assert_eq!(phone.session_open(sealed[..n].to_vec()).unwrap(), b"ping");
        let pong = phone.session_seal(b"pong".to_vec()).unwrap();
        let mut buf = vec![0u8; 128];
        let n = ext_transport.read_message(&pong, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"pong");

        // Junk frame: the handshake attempt fails but the phone must
        // accept the NEXT handshake cleanly (the old code built the
        // responder once, so one bad frame wedged sessions forever).
        let (_hs3, mut msg1c) = ext_session_msg1(&ext, &pin);
        msg1c[7] ^= 0xFF;
        assert!(phone.session_answer(msg1c, SESSION_NOW).is_err());

        // Fresh handshake after the junk: the frame-1 gate applies.
        let mut t4 = ext_open_session(&phone, &mut ext, &pin, &ext_ident);
        let mut sealed4 = vec![0u8; 128];
        let n4 = t4.write_message(b"after junk", &mut sealed4).unwrap();
        assert_eq!(
            phone.session_open(sealed4[..n4].to_vec()).unwrap(),
            b"after junk"
        );

        // Second full Test-connection click: fresh handshake, fresh
        // state.
        let mut t2 = ext_open_session(&phone, &mut ext, &pin, &ext_ident);
        let mut sealed2 = vec![0u8; 128];
        let n2 = t2.write_message(b"ping2", &mut sealed2).unwrap();
        assert_eq!(
            phone.session_open(sealed2[..n2].to_vec()).unwrap(),
            b"ping2"
        );
    }

    /// B5: the static stays reachable for persistence (through the
    /// accessor, never the pin record) so a restart can rebuild a
    /// session-capable object from prefs alone.
    #[test]
    fn pin_carries_session_static_and_resume_answers_sessions() {
        let (phone, mut ext, pin, ext_ident) = paired_pair();
        let static_b64 = phone.session_static_b64().unwrap();
        assert_eq!(static_b64.len(), 43); // 32 bytes url-safe b64
        // The record carries only public ids; the static is not a field.
        let rebuilt = MobileTetherPin {
            ext_alg: pin.ext_alg,
            ext_key: pin.ext_key.clone(),
            pairing_id_b64: pin.pairing_id_b64.clone(),
            session_rid_b64: pin.session_rid_b64.clone(),
        };
        assert_eq!(rebuilt.ext_alg, pin.ext_alg);
        assert_eq!(rebuilt.ext_key, pin.ext_key);
        assert_eq!(rebuilt.pairing_id_b64, pin.pairing_id_b64);
        assert_eq!(rebuilt.session_rid_b64, pin.session_rid_b64);

        let resumed = MobileTether::resume(
            static_b64.clone(),
            pin.pairing_id_b64.clone(),
            pin.session_rid_b64.clone(),
            pin.ext_alg,
            pin.ext_key.clone(),
        )
        .unwrap();
        assert!(resumed.is_paired());

        let mut ext_transport = ext_open_session(&resumed, &mut ext, &pin, &ext_ident);
        let mut sealed = vec![0u8; 128];
        let n = ext_transport
            .write_message(b"late ping", &mut sealed)
            .unwrap();
        assert_eq!(
            resumed.session_open(sealed[..n].to_vec()).unwrap(),
            b"late ping"
        );

        // Bad b64 is refused; nothing is half-built.
        assert!(
            MobileTether::resume(
                "!!!".into(),
                pin.pairing_id_b64.clone(),
                pin.session_rid_b64.clone(),
                1,
                vec![]
            )
            .is_err()
        );
        assert!(
            MobileTether::resume(
                static_b64.clone(),
                "short".into(),
                pin.session_rid_b64.clone(),
                1,
                vec![]
            )
            .is_err()
        );
    }
}
