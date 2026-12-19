//! Phone-side tether pairing surface for the Android driver. The
//! ceremony and NK sessions run here in Rust; Kotlin only shuttles
//! relay frames and renders the SAS screen (no protocol logic crosses
//! the FFI). Every fault maps to [`TetherError::Failed`] with a short
//! reason - the ceremony's own failure taxonomy never crosses the
//! boundary, mirroring the extension's generic pairing_failed.

use std::sync::{Arc, Mutex};

use baluard_tether::ceremony::PhonePairing;
use baluard_tether::counters::{ChargeOutcome, PairingCounters, PairingState};
use baluard_tether::params::{SUITE_V1, session_prologue};
use baluard_tether::request::{
    ActionClass, GateDecision, REQUEST_MAX_BYTES, RequestGate, RequestStatus, decode_request,
    encode_reply, encode_reply_with_payload,
};
use baluard_tether::session::ReplayCache;
use baluard_tether::{PhoneSession, QrPayload, TetherIdentityKey};

use crate::MobileVault;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MobileTetherState {
    Active,
    Paused,
    Revoked,
}

impl From<PairingState> for MobileTetherState {
    fn from(s: PairingState) -> Self {
        match s {
            PairingState::Active => MobileTetherState::Active,
            PairingState::Paused => MobileTetherState::Paused,
            PairingState::Revoked => MobileTetherState::Revoked,
        }
    }
}

/// Metadata for a pending phone-side consent prompt (decision 5b A).
#[derive(uniffi::Record, Clone)]
pub struct MobileConsentPrompt {
    pub req_id: Vec<u8>,
    pub action: String,
    pub entry_title: String,
    pub entry_username: Option<String>,
    pub entry_domain: Option<String>,
    pub claimed_origin: Option<String>,
    pub grant_domain: Option<String>,
    pub requires_uv: bool,
    pub ts_ms: u64,
}

/// Outcome of one inbound Noise frame on the phone session.
#[derive(uniffi::Record)]
pub struct MobileInboundReply {
    pub need_consent: bool,
    pub sealed: Vec<u8>,
    pub prompt: Option<MobileConsentPrompt>,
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
    vault: Option<Arc<MobileVault>>,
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
                vault: None,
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
                vault: None,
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
        if st.gate.counters().state() == PairingState::Revoked {
            return Err(failed("revoked"));
        }
        st.gate.bump_epoch();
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
                    GateDecision::NeedConsent { .. } | GateDecision::AutoApproved { .. } => {
                        RequestStatus::Blocked
                    }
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

    /// Current persisted lifecycle state of this pairing.
    pub fn pairing_state(&self) -> Result<MobileTetherState, TetherError> {
        let st = self.st.lock().map_err(|_| failed("lock"))?;
        Ok(st.gate.counters().state().into())
    }

    /// Exports the pairing's 5a counters and lifecycle state as strict CBOR.
    pub fn export_counters(&self) -> Result<Vec<u8>, TetherError> {
        let st = self.st.lock().map_err(|_| failed("lock"))?;
        Ok(st.gate.counters().encode_cbor())
    }

    /// Restores persisted 5a counters and lifecycle state from strict CBOR.
    pub fn import_counters(&self, data: Vec<u8>) -> Result<(), TetherError> {
        let counters = PairingCounters::decode_cbor(&data)
            .map_err(|e| failed(short_reason(&e)))?;
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        *st.gate.counters_mut() = counters;
        Ok(())
    }

    /// Resumes a paused pairing after biometric confirmation.
    pub fn resume_pairing(&self) -> Result<bool, TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        Ok(st.gate.counters_mut().resume())
    }

    /// Attaches or clears the active unlocked [`MobileVault`] for
    /// tethered request dispatch. Clearing drops all in-memory grants.
    pub fn set_active_vault(&self, vault: Option<Arc<MobileVault>>) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        if vault.is_none() {
            st.gate.clear_grants();
        }
        st.vault = vault;
        Ok(())
    }

    /// Clears all ephemeral in-memory site grants (called on lock,
    /// service stop, or session close).
    pub fn clear_site_grants(&self) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.gate.clear_grants();
        Ok(())
    }

    /// Handles one inbound Noise frame with consent + mobile vault
    /// dispatch (decision 5b step 3).
    pub async fn session_inbound(
        &self,
        frame: Vec<u8>,
        now_ms: u64,
    ) -> Result<MobileInboundReply, TetherError> {
        let reply_only = |sealed: Vec<u8>| MobileInboundReply {
            need_consent: false,
            sealed,
            prompt: None,
        };
        let plaintext = self.session_open(frame)?;
        if plaintext.starts_with(b"{")
            && let Ok(msg) = serde_json::from_slice::<serde_json::Value>(&plaintext)
            && msg.get("t").and_then(|t| t.as_str()) == Some("ping")
        {
            let ts = msg.get("ts").and_then(|v| v.as_u64()).unwrap_or(0);
            let pong = format!(r#"{{"t":"pong","ts":{ts}}}"#);
            return Ok(reply_only(self.session_seal(pong.into_bytes())?));
        }
        if plaintext.len() > REQUEST_MAX_BYTES {
            let reply = encode_reply(&[0u8; 16], RequestStatus::Bad);
            return Ok(reply_only(self.session_seal(reply)?));
        }
        let req = match decode_request(&plaintext) {
            Ok(r) => r,
            Err(_) => {
                let reply = encode_reply(&[0u8; 16], RequestStatus::Bad);
                return Ok(reply_only(self.session_seal(reply)?));
            }
        };
        let req_json = req
            .payload
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
        let cipher_id = extract_cipher_id(req_json.as_ref());

        let vault = {
            let mut st = self.st.lock().map_err(|_| failed("lock"))?;
            st.gate.set_consent_active(true);
            st.vault.clone()
        };

        let needs_vault = matches!(
            baluard_tether::request::action_class(&req.action),
            Some(
                ActionClass::Meta
                    | ActionClass::Secret
                    | ActionClass::Totp
                    | ActionClass::Passkey
            )
        );
        if needs_vault {
            let unlocked = match vault.as_ref() {
                Some(v) => v.state.is_unlocked().await,
                None => false,
            };
            if !unlocked {
                if let Ok(mut st) = self.st.lock() {
                    st.gate.clear_grants();
                }
                let reply = encode_reply(&req.id, RequestStatus::Locked);
                return Ok(reply_only(self.session_seal(reply)?));
            }
        }

        // Origin binding for secret/TOTP reads that carry a page URL
        // (bridge_policy.rs:395-411). Only origin-bound requests carry
        // a grant_domain; URL-less requests never ride or create a grant.
        let mut grant_domain: Option<String> = None;
        if matches!(
            baluard_tether::request::action_class(&req.action),
            Some(ActionClass::Secret | ActionClass::Totp)
        ) && let Some(page_url) = req_json
            .as_ref()
            .and_then(|v| v.get("url"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(cid) = cipher_id.as_deref() else {
                let reply = encode_reply(&req.id, RequestStatus::Bad);
                return Ok(reply_only(self.session_seal(reply)?));
            };
            let v = vault.as_ref().ok_or_else(|| failed("locked"))?;
            let matched = v
                .state
                .ciphers()
                .cipher_matches_uri(cid, page_url)
                .await
                .unwrap_or(false);
            if !matched {
                let reply = encode_reply(&req.id, RequestStatus::Blocked);
                return Ok(reply_only(self.session_seal(reply)?));
            }
            grant_domain = baluard_core::types::web_uri_registrable(page_url);
        }

        let decision = {
            let mut st = self.st.lock().map_err(|_| failed("lock"))?;
            st.gate
                .admit_with_context(&req, cipher_id.as_deref(), grant_domain.as_deref(), now_ms)
        };

        match decision {
            GateDecision::Reject(status) => {
                let reply = encode_reply(&req.id, status);
                Ok(reply_only(self.session_seal(reply)?))
            }
            GateDecision::AutoApproved { class } => {
                let vault = vault.ok_or_else(|| failed("locked"))?;
                if class == ActionClass::Meta {
                    if req.action == "bridge.match" {
                        let domain = extract_match_domain(req.origin.as_deref(), req_json.as_ref());
                        let charge = {
                            let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                            st.gate.counters_mut().charge_match_probe(&domain, now_ms)
                        };
                        match charge {
                            ChargeOutcome::Allowed => {}
                            ChargeOutcome::Throttled { .. } => {
                                return Ok(reply_only(self.session_seal(encode_reply(
                                    &req.id,
                                    RequestStatus::Throttled,
                                ))?));
                            }
                            ChargeOutcome::Blocked | ChargeOutcome::Revoked => {
                                return Ok(reply_only(self.session_seal(encode_reply(
                                    &req.id,
                                    RequestStatus::Blocked,
                                ))?));
                            }
                        }
                        let resp =
                            dispatch_mobile_action(&vault, &req.action, req_json.as_ref(), false)
                                .await;
                        match resp {
                            Ok((bytes, had_hits)) => {
                                if had_hits {
                                    let hit_charge = {
                                        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                                        st.gate.counters_mut().charge_match_hit(&domain, now_ms)
                                    };
                                    if matches!(hit_charge, ChargeOutcome::Throttled { .. }) {
                                        return Ok(reply_only(self.session_seal(encode_reply(
                                            &req.id,
                                            RequestStatus::Throttled,
                                        ))?));
                                    }
                                }
                                Ok(reply_only(self.session_seal(encode_reply_with_payload(
                                    &req.id,
                                    RequestStatus::Ok,
                                    Some(&bytes),
                                ))?))
                            }
                            Err(st_err) => Ok(reply_only(self.session_seal(encode_reply(&req.id, st_err))?)),
                        }
                    } else {
                        let reply = match dispatch_mobile_action(
                            &vault,
                            &req.action,
                            req_json.as_ref(),
                            false,
                        )
                        .await
                        {
                                Ok((bytes, _)) => encode_reply_with_payload(
                                    &req.id,
                                    RequestStatus::Ok,
                                    Some(&bytes),
                                ),
                                Err(st_err) => encode_reply(&req.id, st_err),
                            };
                        Ok(reply_only(self.session_seal(reply)?))
                    }
                } else {
                    let charge = {
                        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                        st.gate.counters_mut().charge_secret_read(now_ms)
                    };
                    match charge {
                        ChargeOutcome::Allowed => {}
                        ChargeOutcome::Throttled { .. } => {
                            return Ok(reply_only(self.session_seal(encode_reply(
                                &req.id,
                                RequestStatus::Throttled,
                            ))?));
                        }
                        ChargeOutcome::Revoked => {
                            self.revoke_pairing()?;
                            return Err(failed("revoked"));
                        }
                        ChargeOutcome::Blocked => {
                            return Ok(reply_only(self.session_seal(encode_reply(
                                &req.id,
                                RequestStatus::Blocked,
                            ))?));
                        }
                    }
                    let reply = match dispatch_mobile_action(
                        &vault,
                        &req.action,
                        req_json.as_ref(),
                        false,
                    )
                    .await
                    {
                            Ok((bytes, _)) => encode_reply_with_payload(
                                &req.id,
                                RequestStatus::Ok,
                                Some(&bytes),
                            ),
                            Err(st_err) => encode_reply(&req.id, st_err),
                        };
                    Ok(reply_only(self.session_seal(reply)?))
                }
            }
            GateDecision::NeedConsent { class } => {
                let vault = vault.ok_or_else(|| failed("locked"))?;
                let meta = if class == ActionClass::Passkey {
                    Some(lookup_passkey_meta(
                        &req.action,
                        req_json.as_ref(),
                        req.origin.as_deref(),
                    ))
                } else {
                    match cipher_id.as_deref() {
                        Some(cid) => lookup_cipher_meta(&vault, cid).await,
                        None => None,
                    }
                };
                let Some(meta) = meta else {
                    let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                    st.gate.resolve(&req.id, RequestStatus::Bad, now_ms);
                    drop(st);
                    return Ok(reply_only(
                        self.session_seal(encode_reply(&req.id, RequestStatus::Bad))?,
                    ));
                };
                let pending_reply_sealed =
                    self.session_seal(encode_reply(&req.id, RequestStatus::Pending))?;
                Ok(MobileInboundReply {
                    need_consent: true,
                    sealed: pending_reply_sealed,
                    prompt: Some(MobileConsentPrompt {
                        req_id: req.id.to_vec(),
                        action: req.action,
                        entry_title: meta.0,
                        entry_username: meta.1,
                        entry_domain: meta.2,
                        claimed_origin: req.origin,
                        grant_domain,
                        requires_uv: class == ActionClass::Passkey,
                        ts_ms: req.ts_ms,
                    }),
                })
            }
        }
    }

    /// Resolves a pending consent prompt after a human tap (or expiry)
    /// and returns the sealed terminal reply. When `grant_site` is true
    /// and the request was origin-bound, grants the site for 30 min.
    /// `ActionClass::Passkey` refuses unless `uv_verified` is true and
    /// never creates a site grant.
    pub async fn consent_resolve(
        &self,
        req_id: Vec<u8>,
        approved: bool,
        grant_site: bool,
        uv_verified: bool,
        now_ms: u64,
    ) -> Result<Vec<u8>, TetherError> {
        let id: [u8; 16] = req_id.try_into().map_err(|_| failed("id len"))?;
        let (pending, status, vault) = {
            let mut st = self.st.lock().map_err(|_| failed("lock"))?;
            let Some((pending, status)) = st.gate.resolve_pending(&id, approved, now_ms) else {
                drop(st);
                return self.session_seal(encode_reply(&id, RequestStatus::Expired));
            };
            (pending, status, st.vault.clone())
        };
        if status != RequestStatus::Ok {
            return self.session_seal(encode_reply(&id, status));
        }
        if pending.class == ActionClass::Passkey && !uv_verified {
            return self.session_seal(encode_reply(&id, RequestStatus::Blocked));
        }
        let Some(vault) = vault else {
            if let Ok(mut st) = self.st.lock() {
                st.gate.clear_grants();
            }
            return self.session_seal(encode_reply(&id, RequestStatus::Locked));
        };
        if !vault.state.is_unlocked().await {
            if let Ok(mut st) = self.st.lock() {
                st.gate.clear_grants();
            }
            return self.session_seal(encode_reply(&id, RequestStatus::Locked));
        }
        if matches!(
            pending.action.as_str(),
            "vault.get" | "cipher.totp_code" | "passkey.provider_assert" | "passkey.verify"
        ) {
            let charge = {
                let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                st.gate.counters_mut().charge_secret_read(now_ms)
            };
            match charge {
                ChargeOutcome::Allowed => {}
                ChargeOutcome::Throttled { .. } => {
                    return self.session_seal(encode_reply(&id, RequestStatus::Throttled));
                }
                ChargeOutcome::Revoked => {
                    self.revoke_pairing()?;
                    return Err(failed("revoked"));
                }
                ChargeOutcome::Blocked => {
                    return self.session_seal(encode_reply(&id, RequestStatus::Blocked));
                }
            }
        }
        let req_json = pending
            .payload
            .as_deref()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok());
        match dispatch_mobile_action(&vault, &pending.action, req_json.as_ref(), uv_verified).await
        {
            Ok((bytes, _)) => {
                if pending.action == "vault.get"
                    && let Some(cid) = pending.cipher_id
                {
                    let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                    st.gate.arm_fill_bundle(cid, now_ms);
                }
                if grant_site && let Some(dom) = pending.grant_domain {
                    let mut st = self.st.lock().map_err(|_| failed("lock"))?;
                    st.gate.grant_site(&dom, pending.class, now_ms);
                }
                self.session_seal(encode_reply_with_payload(
                    &id,
                    RequestStatus::Ok,
                    Some(&bytes),
                ))
            }
            Err(st_err) => self.session_seal(encode_reply(&id, st_err)),
        }
    }

    /// Permanently revokes the pairing and drops any live session.
    pub fn revoke_pairing(&self) -> Result<(), TetherError> {
        let mut st = self.st.lock().map_err(|_| failed("lock"))?;
        st.gate.counters_mut().revoke();
        st.gate.clear_grants();
        st.session = None;
        Ok(())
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

fn extract_cipher_id(payload: Option<&serde_json::Value>) -> Option<String> {
    let v = payload?;
    v.get("id")
        .or_else(|| v.get("cipher_id"))
        .and_then(|s| s.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn extract_match_domain(origin: Option<&str>, payload: Option<&serde_json::Value>) -> String {
    let raw = origin
        .or_else(|| {
            payload
                .and_then(|v| v.get("url").or_else(|| v.get("origin")))
                .and_then(|s| s.as_str())
        })
        .unwrap_or("");
    baluard_core::types::web_uri_registrable(raw).unwrap_or_else(|| raw.to_string())
}

async fn lookup_cipher_meta(
    vault: &MobileVault,
    cipher_id: &str,
) -> Option<(String, Option<String>, Option<String>)> {
    let metas = vault.state.ciphers().list_cipher_meta().await.ok()?;
    let m = metas.into_iter().find(|m| m.id.to_string() == cipher_id)?;
    let domain = vault
        .state
        .ciphers()
        .get_cipher(cipher_id, false)
        .await
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| {
            v.get("kind")
                .and_then(|k| k.get("data"))
                .and_then(|d| d.get("uris"))
                .and_then(|u| u.as_array())
                .and_then(|arr| arr.first())
                .and_then(|u| u.get("uri"))
                .and_then(|s| s.as_str())
                .and_then(baluard_core::types::web_uri_registrable)
        });
    Some((m.name, m.username, domain))
}

fn lookup_passkey_meta(
    action: &str,
    payload: Option<&serde_json::Value>,
    origin: Option<&str>,
) -> (String, Option<String>, Option<String>) {
    let inner_req = payload
        .and_then(|v| v.get("request_json"))
        .and_then(|s| s.as_str())
        .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok());
    let payload_origin = payload
        .and_then(|v| v.get("origin"))
        .and_then(|s| s.as_str());
    let origin_dom = origin
        .or(payload_origin)
        .and_then(baluard_core::types::web_uri_registrable);
    match action {
        "passkey.provider_register" => {
            let rp_id = inner_req
                .as_ref()
                .and_then(|r| r.get("rp"))
                .and_then(|rp| rp.get("id"))
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let rp_name = inner_req
                .as_ref()
                .and_then(|r| r.get("rp"))
                .and_then(|rp| rp.get("name"))
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let user_name = inner_req
                .as_ref()
                .and_then(|r| r.get("user"))
                .and_then(|u| u.get("name").or_else(|| u.get("displayName")))
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let dom = rp_id.or(origin_dom);
            let title = rp_name
                .or_else(|| dom.clone())
                .unwrap_or_else(|| "Save passkey".to_string());
            (title, user_name, dom)
        }
        "passkey.provider_assert" => {
            let rp_id = inner_req
                .as_ref()
                .and_then(|r| r.get("rpId"))
                .and_then(|s| s.as_str())
                .map(str::to_string);
            let dom = rp_id.or(origin_dom);
            let title = dom
                .clone()
                .unwrap_or_else(|| "Sign in with passkey".to_string());
            (title, None, dom)
        }
        _ => (
            "Verify master password".to_string(),
            None,
            origin_dom,
        ),
    }
}

async fn dispatch_mobile_action(
    vault: &MobileVault,
    action: &str,
    payload: Option<&serde_json::Value>,
    uv_verified: bool,
) -> Result<(Vec<u8>, bool), RequestStatus> {
    match action {
        "vault.get" => {
            let id = extract_cipher_id(payload).ok_or(RequestStatus::Bad)?;
            let json = vault
                .state
                .ciphers()
                .get_cipher(&id, true)
                .await
                .map_err(|_| RequestStatus::Bad)?;
            Ok((json.into_bytes(), false))
        }
        "cipher.totp_code" => {
            let id = extract_cipher_id(payload).ok_or(RequestStatus::Bad)?;
            let code = vault
                .state
                .ciphers()
                .totp_code(&id)
                .await
                .map_err(|_| RequestStatus::Bad)?;
            let out = serde_json::json!({ "code": code }).to_string();
            Ok((out.into_bytes(), false))
        }
        "bridge.match" => {
            let target = payload
                .and_then(|v| v.get("url").or_else(|| v.get("origin")))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .trim();
            if target.is_empty() {
                return Err(RequestStatus::Bad);
            }
            let json = vault
                .state
                .ciphers()
                .autofill_query(target)
                .await
                .map_err(|_| RequestStatus::Bad)?;
            let had_hits = serde_json::from_str::<serde_json::Value>(&json)
                .ok()
                .and_then(|v| {
                    v.get("ciphers")
                        .and_then(|c| c.as_array())
                        .map(|a| !a.is_empty())
                        .or_else(|| v.as_array().map(|a| !a.is_empty()))
                })
                .unwrap_or(false);
            Ok((json.into_bytes(), had_hits))
        }
        "bridge.search" => {
            let query = payload
                .and_then(|v| v.get("query"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if query.is_empty() {
                return Err(RequestStatus::Bad);
            }
            let metas = vault
                .state
                .ciphers()
                .list_cipher_meta()
                .await
                .map_err(|_| RequestStatus::Bad)?;
            let rows: Vec<serde_json::Value> = metas
                .into_iter()
                .filter(|m| {
                    !m.archived
                        && (m.name.to_ascii_lowercase().contains(&query)
                            || m.username
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&query))
                })
                .take(20)
                .map(|m| {
                    serde_json::json!({
                        "id": m.id.to_string(),
                        "name": m.name,
                        "username": m.username,
                        "cipher_type": format!("{:?}", m.cipher_type).to_lowercase(),
                    })
                })
                .collect();
            let out = serde_json::json!({ "ciphers": rows }).to_string();
            Ok((out.into_bytes(), false))
        }
        "bridge.config" => {
            let raw = vault
                .state
                .settings_get()
                .await
                .map_err(|_| RequestStatus::Bad)?;
            let default_uri_match = serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v.get("default_uri_match").cloned())
                .unwrap_or_default();
            let out = serde_json::json!({ "default_uri_match": default_uri_match }).to_string();
            Ok((out.into_bytes(), false))
        }
        "sync.autosync_status" => {
            let out = serde_json::json!({ "autosync": false }).to_string();
            Ok((out.into_bytes(), false))
        }
        "passkey.list" => {
            let payload_str = payload
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            let json = vault
                .state
                .ciphers()
                .passkey_list(&payload_str)
                .await
                .map_err(|_| RequestStatus::Bad)?;
            Ok((json.into_bytes(), false))
        }
        "passkey.provider_register" => {
            if !uv_verified {
                return Err(RequestStatus::Blocked);
            }
            let payload_str = payload
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            let (request_json, origin, cdj, cdh, _claimed_uv) =
                baluard_runtime::bridge_policy::provider_register_args(&payload_str)
                    .map_err(|_| RequestStatus::Bad)?;
            let json = vault
                .state
                .ciphers()
                .passkey_provider_register(
                    &request_json,
                    &origin,
                    cdj.as_deref(),
                    cdh.as_deref(),
                    true,
                )
                .await
                .map_err(|_| RequestStatus::Bad)?;
            Ok((json.into_bytes(), false))
        }
        "passkey.provider_assert" => {
            if !uv_verified {
                return Err(RequestStatus::Blocked);
            }
            let payload_str = payload
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string());
            let (request_json, origin, cred, cdj, cdh, _claimed_uv) =
                baluard_runtime::bridge_policy::provider_assert_args(&payload_str)
                    .map_err(|_| RequestStatus::Bad)?;
            let json = vault
                .state
                .ciphers()
                .passkey_provider_assert(
                    &request_json,
                    &origin,
                    &cred,
                    cdj.as_deref(),
                    cdh.as_deref(),
                    true,
                )
                .await
                .map_err(|_| RequestStatus::Bad)?;
            Ok((json.into_bytes(), false))
        }
        "passkey.verify" => {
            if !uv_verified {
                return Err(RequestStatus::Blocked);
            }
            let pw = payload
                .and_then(|v| v.get("master_password"))
                .and_then(|p| p.as_str())
                .map(|s| zeroize::Zeroizing::new(s.to_string()))
                .unwrap_or_default();
            let vault_key = vault.state.vault_path.to_string_lossy().into_owned();
            let permit = baluard_runtime::rate_limit::claim_vault_attempt(&vault_key)
                .map_err(|_| RequestStatus::Throttled)?;
            match vault.state.auth().verify_master_password_for_uv(&pw).await {
                Ok(()) => {
                    permit.commit_success();
                    Ok((b"{}".to_vec(), false))
                }
                Err(e) => {
                    if matches!(e, baluard_runtime::error::RuntimeError::WrongPassword) {
                        permit.commit_failure();
                    } else {
                        permit.commit_neutral();
                    }
                    Err(RequestStatus::Bad)
                }
            }
        }
        _ => Err(RequestStatus::Blocked),
    }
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

    #[test]
    fn counters_persist_and_revoke_blocks_sessions() {
        let (phone, ext, pin, _ext_ident) = paired_pair();
        assert_eq!(phone.pairing_state().unwrap(), MobileTetherState::Active);

        let snap = phone.export_counters().unwrap();
        let static_b64 = phone.session_static_b64().unwrap();
        let resumed = MobileTether::resume(
            static_b64,
            pin.pairing_id_b64.clone(),
            pin.session_rid_b64.clone(),
            pin.ext_alg,
            pin.ext_key.clone(),
        )
        .unwrap();
        resumed.import_counters(snap).unwrap();
        assert_eq!(resumed.pairing_state().unwrap(), MobileTetherState::Active);

        resumed.revoke_pairing().unwrap();
        assert_eq!(resumed.pairing_state().unwrap(), MobileTetherState::Revoked);
        let (_hs, msg1) = ext_session_msg1(&ext, &pin);
        assert!(resumed.session_answer(msg1, SESSION_NOW).is_err());
    }

    #[tokio::test]
    async fn session_inbound_and_consent_resolve_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("v");
        let vault = crate::create_vault(
            vault_path.to_string_lossy().to_string(),
            "MasterPass-123!".into(),
            "Test".into(),
        )
        .await
        .unwrap();
        let cipher_id = vault
            .add_cipher(
                serde_json::json!({
                    "name": "Example Login",
                    "kind": {
                        "type": "login",
                        "data": {
                            "username": "alice@example.com",
                            "password": "s3cr3t-password",
                            "uris": [{"uri": "https://login.example.com/auth"}],
                            "totp_uri": null,
                            "autofill_on_page_load": false,
                            "password_revision_date": null,
                            "favicon": null,
                            "fido2_credentials": null
                        }
                    }
                })
                .to_string(),
            )
            .await
            .unwrap();

        let (phone, mut ext, pin, ext_ident) = paired_pair();
        phone.set_active_vault(Some(vault.clone())).unwrap();
        let mut ext_transport = ext_open_session(&phone, &mut ext, &pin, &ext_ident);

        let seal_req = |tr: &mut snow::TransportState, id: [u8; 16], action: &str, payload: &[u8]| {
            let mut plain = Vec::new();
            baluard_tether::cbor::write_map_header(&mut plain, 7);
            baluard_tether::cbor::write_text(&mut plain, "t");
            baluard_tether::cbor::write_text(&mut plain, "req");
            baluard_tether::cbor::write_text(&mut plain, "v");
            baluard_tether::cbor::write_uint(&mut plain, 1);
            baluard_tether::cbor::write_text(&mut plain, "id");
            baluard_tether::cbor::write_bytes(&mut plain, &id);
            baluard_tether::cbor::write_text(&mut plain, "ts_ms");
            baluard_tether::cbor::write_uint(&mut plain, SESSION_NOW + 200);
            baluard_tether::cbor::write_text(&mut plain, "deadline_ms");
            baluard_tether::cbor::write_uint(&mut plain, SESSION_NOW + 10_000);
            baluard_tether::cbor::write_text(&mut plain, "action");
            baluard_tether::cbor::write_text(&mut plain, action);
            baluard_tether::cbor::write_text(&mut plain, "payload");
            baluard_tether::cbor::write_bytes(&mut plain, payload);
            let mut out = vec![0u8; 2048];
            let n = tr.write_message(&plain, &mut out).unwrap();
            out[..n].to_vec()
        };

        // 1. bridge.match is Meta -> AutoApproved without tap.
        let match_frame = seal_req(
            &mut ext_transport,
            [1u8; 16],
            "bridge.match",
            br#"{"url":"https://login.example.com"}"#,
        );
        let res1 = phone
            .session_inbound(match_frame, SESSION_NOW + 200)
            .await
            .unwrap();
        assert!(!res1.need_consent);
        let mut buf = vec![0u8; 4096];
        let n = ext_transport.read_message(&res1.sealed, &mut buf).unwrap();
        let (rid, st, payload) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(rid, [1u8; 16]);
        assert_eq!(st, RequestStatus::Ok);
        assert!(payload.is_some());

        // 2. vault.get -> NeedConsent with metadata, then consent_resolve(true) -> Ok + password.
        let get_payload = serde_json::json!({ "id": cipher_id }).to_string();
        let get_frame = seal_req(&mut ext_transport, [2u8; 16], "vault.get", get_payload.as_bytes());
        let res2 = phone
            .session_inbound(get_frame, SESSION_NOW + 300)
            .await
            .unwrap();
        assert!(res2.need_consent);
        let prompt = res2.prompt.unwrap();
        assert_eq!(prompt.entry_title, "Example Login");
        assert_eq!(prompt.entry_username.as_deref(), Some("alice@example.com"));
        assert_eq!(prompt.entry_domain.as_deref(), Some("example.com"));
        let n = ext_transport
            .read_message(&res2.sealed, &mut buf)
            .unwrap();
        let (_, pst, _) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(pst, RequestStatus::Pending);

        let ok_sealed = phone
            .consent_resolve(prompt.req_id, true, false, false, SESSION_NOW + 400)
            .await
            .unwrap();
        let n = ext_transport.read_message(&ok_sealed, &mut buf).unwrap();
        let (_, ost, opayload) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(ost, RequestStatus::Ok);
        let secret_json = String::from_utf8(opayload.unwrap()).unwrap();
        assert!(secret_json.contains("s3cr3t-password"));

        // 3. Origin-bound vault.get with grant_site=true grants example.com.
        let bound_payload = serde_json::json!({
            "id": cipher_id,
            "url": "https://example.com/login"
        })
        .to_string();
        let f3 = seal_req(&mut ext_transport, [3u8; 16], "vault.get", bound_payload.as_bytes());
        let r3 = phone.session_inbound(f3, SESSION_NOW + 500).await.unwrap();
        assert!(r3.need_consent);
        let p3 = r3.prompt.unwrap();
        assert_eq!(p3.grant_domain.as_deref(), Some("example.com"));
        ext_transport.read_message(&r3.sealed, &mut buf).unwrap();
        let r3_resolved = phone
            .consent_resolve(p3.req_id, true, true, false, SESSION_NOW + 600)
            .await
            .unwrap();
        ext_transport.read_message(&r3_resolved, &mut buf).unwrap();

        // Next origin-bound vault.get on app.example.com auto-approves.
        let bound2_payload = serde_json::json!({
            "id": cipher_id,
            "url": "https://app.example.com/settings"
        })
        .to_string();
        let f4 = seal_req(&mut ext_transport, [4u8; 16], "vault.get", bound2_payload.as_bytes());
        let r4 = phone.session_inbound(f4, SESSION_NOW + 700).await.unwrap();
        assert!(!r4.need_consent);
        let n = ext_transport.read_message(&r4.sealed, &mut buf).unwrap();
        let (_, st4, _) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(st4, RequestStatus::Ok);

        // URL-less vault.get never rides the grant.
        let f5 = seal_req(&mut ext_transport, [5u8; 16], "vault.get", get_payload.as_bytes());
        let r5 = phone.session_inbound(f5, SESSION_NOW + 800).await.unwrap();
        assert!(r5.need_consent);
        assert!(r5.prompt.unwrap().grant_domain.is_none());
        ext_transport.read_message(&r5.sealed, &mut buf).unwrap();

        // Mismatched page URL is blocked by origin binding.
        let evil_payload = serde_json::json!({
            "id": cipher_id,
            "url": "https://evil.example.org/login"
        })
        .to_string();
        let f6 = seal_req(&mut ext_transport, [6u8; 16], "vault.get", evil_payload.as_bytes());
        let r6 = phone.session_inbound(f6, SESSION_NOW + 900).await.unwrap();
        assert!(!r6.need_consent);
        let n = ext_transport.read_message(&r6.sealed, &mut buf).unwrap();
        let (_, st6, _) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(st6, RequestStatus::Blocked);

        // Clearing active vault (lock) wipes all grants.
        phone.set_active_vault(None).unwrap();
        phone.set_active_vault(Some(vault)).unwrap();
        let f7 = seal_req(&mut ext_transport, [7u8; 16], "vault.get", bound_payload.as_bytes());
        let r7 = phone.session_inbound(f7, SESSION_NOW + 1_000).await.unwrap();
        assert!(r7.need_consent);
    }

    #[tokio::test]
    async fn passkey_requires_uv_and_never_grants() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("v");
        let vault = crate::create_vault(
            vault_path.to_string_lossy().to_string(),
            "MasterPass-123!".into(),
            "Test".into(),
        )
        .await
        .unwrap();

        let (phone, mut ext, pin, ext_ident) = paired_pair();
        phone.set_active_vault(Some(vault)).unwrap();
        let mut ext_transport = ext_open_session(&phone, &mut ext, &pin, &ext_ident);
        let seal_req = |tr: &mut snow::TransportState, id: [u8; 16], action: &str, payload: &[u8]| {
            let mut plain = Vec::new();
            baluard_tether::cbor::write_map_header(&mut plain, 7);
            baluard_tether::cbor::write_text(&mut plain, "t");
            baluard_tether::cbor::write_text(&mut plain, "req");
            baluard_tether::cbor::write_text(&mut plain, "v");
            baluard_tether::cbor::write_uint(&mut plain, 1);
            baluard_tether::cbor::write_text(&mut plain, "id");
            baluard_tether::cbor::write_bytes(&mut plain, &id);
            baluard_tether::cbor::write_text(&mut plain, "ts_ms");
            baluard_tether::cbor::write_uint(&mut plain, SESSION_NOW + 200);
            baluard_tether::cbor::write_text(&mut plain, "deadline_ms");
            baluard_tether::cbor::write_uint(&mut plain, SESSION_NOW + 10_000);
            baluard_tether::cbor::write_text(&mut plain, "action");
            baluard_tether::cbor::write_text(&mut plain, action);
            baluard_tether::cbor::write_text(&mut plain, "payload");
            baluard_tether::cbor::write_bytes(&mut plain, payload);
            let mut out = vec![0u8; 2048];
            let n = tr.write_message(&plain, &mut out).unwrap();
            out[..n].to_vec()
        };
        let mut buf = vec![0u8; 4096];

        // passkey.verify requires consent with requires_uv=true and refuses when uv_verified=false.
        let verify_payload = serde_json::json!({ "master_password": "MasterPass-123!" }).to_string();
        let f1 = seal_req(
            &mut ext_transport,
            [21u8; 16],
            "passkey.verify",
            verify_payload.as_bytes(),
        );
        let r1 = phone.session_inbound(f1, SESSION_NOW + 200).await.unwrap();
        assert!(r1.need_consent);
        let p1 = r1.prompt.unwrap();
        assert!(p1.requires_uv);
        assert!(p1.grant_domain.is_none());
        ext_transport.read_message(&r1.sealed, &mut buf).unwrap();

        let no_uv = phone
            .consent_resolve(p1.req_id, true, true, false, SESSION_NOW + 300)
            .await
            .unwrap();
        let n = ext_transport.read_message(&no_uv, &mut buf).unwrap();
        let (_, st1, _) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(st1, RequestStatus::Blocked);

        // With uv_verified=true, passkey.verify succeeds.
        let f2 = seal_req(
            &mut ext_transport,
            [22u8; 16],
            "passkey.verify",
            verify_payload.as_bytes(),
        );
        let r2 = phone.session_inbound(f2, SESSION_NOW + 400).await.unwrap();
        let p2 = r2.prompt.unwrap();
        ext_transport.read_message(&r2.sealed, &mut buf).unwrap();
        let with_uv = phone
            .consent_resolve(p2.req_id, true, true, true, SESSION_NOW + 500)
            .await
            .unwrap();
        let n = ext_transport.read_message(&with_uv, &mut buf).unwrap();
        let (_, st2, _) = baluard_tether::request::decode_reply(&buf[..n]).unwrap();
        assert_eq!(st2, RequestStatus::Ok);
    }
}
