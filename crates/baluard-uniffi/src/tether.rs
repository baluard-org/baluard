//! Phone-side tether pairing surface for the Android driver. The
//! ceremony and NK sessions run here in Rust; Kotlin only shuttles
//! relay frames and renders the SAS screen (no protocol logic crosses
//! the FFI). Every fault maps to [`TetherError::Failed`] with a short
//! reason - the ceremony's own failure taxonomy never crosses the
//! boundary, mirroring the extension's generic pairing_failed.

use std::sync::{Arc, Mutex};

use baluard_tether::ceremony::PhonePairing;
use baluard_tether::params::{SUITE_V1, session_prologue};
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

struct TetherState {
    pairing: Option<PhonePairing>,
    session: Option<PhoneSession>,
    session_static: Option<[u8; 32]>,
    pin: Option<MobileTetherPin>,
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
            }),
        })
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
            .map_err(|e| failed(e.to_string()))?;
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.pairing = Some(pairing);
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
            .map_err(|e| failed(e.to_string()))?;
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
        pairing.frame1(now_ms).map_err(|e| failed(e.to_string()))
    }

    /// User accepted the SAS; returns the signed approval frame.
    pub fn confirm(&self, now_ms: u64) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
        pairing
            .on_user_confirmed(now_ms)
            .map_err(|e| failed(e.to_string()))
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
                .map_err(|e| failed(e.to_string()))?;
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
            pairing.finish().map_err(|e| failed(e.to_string()))?;
        }
        Ok(record)
    }

    /// Time-driven transitions; call from a timer.
    pub fn poll(&self, now_ms: u64) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pairing = st.pairing.as_mut().ok_or_else(|| failed("phase"))?;
        pairing.poll(now_ms).map_err(|e| failed(e.to_string()))
    }

    /// Whether the pin committed (paired).
    pub fn is_paired(&self) -> bool {
        self.st.lock().map(|s| s.pin.is_some()).unwrap_or(false)
    }

    /// Answers the extension's session msg1 with msg2 (first NK
    /// session after pairing).
    pub fn session_answer(&self, msg1: Vec<u8>) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        let pin = st.pin.as_ref().ok_or_else(|| failed("phase"))?;
        let static_key = st.session_static.as_ref().ok_or_else(|| failed("phase"))?;
        if st.session.is_none() {
            let pairing_id: [u8; 16] = b64_bytes(&pin.pairing_id_b64)?;
            let session_rid: [u8; 16] = b64_bytes(&pin.session_rid_b64)?;
            let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
            st.session =
                Some(PhoneSession::new(static_key, &prologue).map_err(|e| failed(e.to_string()))?);
        }
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .answer(&msg1)
            .map_err(|e| failed(e.to_string()))
    }

    /// Seals one application frame for the extension.
    pub fn session_seal(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .seal(&plaintext)
            .map_err(|e| failed(e.to_string()))
    }

    /// Opens one sealed frame from the extension.
    pub fn session_open(&self, frame: Vec<u8>) -> Result<Vec<u8>, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.session
            .as_mut()
            .ok_or_else(|| failed("phase"))?
            .open(&frame)
            .map_err(|e| failed(e.to_string()))
    }
}

fn b64_bytes(s: &str) -> Result<[u8; 16], TetherError> {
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

    #[test]
    fn phone_object_pairs_and_sessions_against_an_extension() {
        let ext_ident = TetherIdentityKey::from_seed(std::array::from_fn(|i| (i * 7) as u8));
        let (mut ext, qr) = ExtensionPairing::begin(
            CeremonyRid::new([0x11; 16]),
            TetherPairingSecret::new([0x22; 16]),
            vec!["wss://relay.example.invalid".into()],
            ext_ident,
            1_000,
        )
        .unwrap();
        let qr_bytes = qr.encode().unwrap();

        let phone = MobileTether::new();
        let begin = phone.begin(qr_bytes, 1_100).unwrap();
        assert_eq!(
            begin.relays,
            vec!["wss://relay.example.invalid".to_string()]
        );
        let msg2 = ext.on_msg1(&begin.msg1, 1_200).unwrap();

        let sas = phone.on_msg2(msg2, 1_300).unwrap();
        ext.on_msg3(&sas.msg3, 1_400).unwrap();

        let f1 = phone.frame1(1_450).unwrap();
        let prompt = ext.on_frame1(&f1, 1_500).unwrap();
        assert_eq!(prompt.digits, sas.sas);

        let approval = phone.confirm(1_600).unwrap();
        assert!(ext.on_approval(&approval, 1_650).unwrap().is_none());
        let ack = ext.on_user_confirmed(1_700).unwrap().unwrap();
        let pin = phone.on_ack(ack, 1_800).unwrap();
        assert_eq!(pin.pairing_id_b64.len(), 22);
        assert!(phone.is_paired());

        // NK session over the phone's per-pairing static, exactly the
        // relay choreography the shells drive.
        let ext_pins = ext.pins().expect("extension pins committed");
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
        let (hs, msg1) = session_initiator(&ext_pins.phone_static, &prologue).unwrap();
        let msg2 = phone.session_answer(msg1).unwrap();
        let mut ext_transport = baluard_tether::session::complete_initiator(hs, &msg2).unwrap();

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
    fn phone_object_refuses_work_outside_the_ceremony() {
        let phone = MobileTether::new();
        assert!(phone.frame1(1).is_err());
        assert!(phone.poll(1).is_err());
        assert!(phone.session_seal(vec![1]).is_err());
        assert!(!phone.is_paired());
    }
}
