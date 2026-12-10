//! Tether pairing ceremony surface for the extension's dedicated tab
//! (ADR 0114, certified pairing note). One ceremony per wasm instance:
//! the page drives ops over the `bw_call` JSON bridge and relays wire
//! bytes over WebSocket to the rendezvous relay. Every protocol
//! failure maps to the generic `pairing_failed` error; variant detail
//! stays in the local error string for the page's debug log.

use baluard_tether::PairingError;
use baluard_tether::ceremony::ExtensionPairing;
use baluard_tether::ceremony::ExtensionPins;
use baluard_tether::ceremony::PinState;
use baluard_tether::ceremony::SasPrompt;
use baluard_tether::keys::CeremonyRid;
use baluard_tether::keys::TetherIdentityKey;
use baluard_tether::keys::TetherPairingSecret;
use baluard_tether::params::SUITE_V1;
use baluard_tether::params::session_prologue;
use baluard_tether::session::complete_initiator;
use baluard_tether::session::session_initiator;
use serde_json::json;
use std::cell::RefCell;

fn b64_encode(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode(value: &serde_json::Value, field: &str) -> Result<Vec<u8>, String> {
    use base64::Engine as _;
    let raw = value
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing {field}"))?;
    base64::engine::general_purpose::STANDARD
        .decode(raw)
        .map_err(|e| format!("{field} base64: {e}"))
}

fn random16() -> Result<[u8; 16], String> {
    // Same transport as fill_random: the loader backs bw_random_fill with
    // Web Crypto. Using getrandom's wasm_js backend here would drag
    // wasm-bindgen glue imports into the raw cdylib, breaking the
    // minimal-import posture (ADR 0118).
    #[cfg(target_arch = "wasm32")]
    {
        #[link(wasm_import_module = "env")]
        unsafe extern "C" {
            fn bw_random_fill(ptr: *mut u8, len: usize) -> i32;
        }
        let mut buf = [0u8; 16];
        let rc = unsafe { bw_random_fill(buf.as_mut_ptr(), buf.len()) };
        if rc != 0 {
            return Err("rng fill failed".to_string());
        }
        Ok(buf)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut buf = [0u8; 16];
        getrandom::fill(&mut buf).map_err(|e| format!("rng: {e}"))?;
        Ok(buf)
    }
}

fn now_of(req: &serde_json::Value) -> Result<u64, String> {
    req.get("now_ms")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing now_ms".to_string())
}

fn pairing_err(e: PairingError) -> String {
    // One generic failure on the client surface; the variant detail is
    // for the page's debug log only.
    format!("pairing_failed:{e:?}")
}

fn pins_json(pins: &ExtensionPins, now_ms: u64) -> serde_json::Value {
    let state = match pins.state(now_ms) {
        PinState::Tentative => "tentative",
        PinState::Final => "final",
        PinState::Expired => "expired",
    };
    json!({
        "state": state,
        "pairing_id_b64": b64_encode(pins.pairing_id.expose()),
        "session_rid_b64": b64_encode(pins.session_rid.expose()),
        "phone_ident_b64": b64_encode(&pins.phone_ident),
        "phone_static_b64": b64_encode(&pins.phone_static),
    })
}

#[derive(Default)]
struct TetherState {
    pairing: Option<ExtensionPairing>,
    session_hs: Option<snow::HandshakeState>,
    session: Option<snow::TransportState>,
}

thread_local! {
    static TETHER: RefCell<TetherState> = RefCell::new(TetherState::default());
}

/// Clears all tether state; wired into the global wipe op.
pub(crate) fn reset() {
    TETHER.with(|cell| {
        *cell.borrow_mut() = TetherState::default();
    });
}

fn with_pairing<T>(
    f: impl FnOnce(&mut ExtensionPairing) -> Result<T, String>,
) -> Result<T, String> {
    TETHER.with(|cell| {
        let mut state = cell.borrow_mut();
        let pairing = state.pairing.as_mut().ok_or("no active pairing")?;
        f(pairing)
    })
}

pub(crate) fn handle_tether_op(op: &str, req: &serde_json::Value) -> Result<String, String> {
    match op {
        "tether_pairing_begin" => {
            let now_ms = now_of(req)?;
            let relays: Vec<String> = req
                .get("relays")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .ok_or("missing relays")?;
            let seed = b64_decode(req, "ident_seed_b64")?;
            let seed: [u8; 32] = seed
                .try_into()
                .map_err(|_| "ident_seed_b64 must be 32 bytes")?;
            let ident = TetherIdentityKey::from_seed(seed);
            let (pairing, qr) = ExtensionPairing::begin(
                CeremonyRid::new(random16()?),
                TetherPairingSecret::new(random16()?),
                relays.clone(),
                ident,
                now_ms,
            )
            .map_err(pairing_err)?;
            TETHER.with(|cell| {
                cell.borrow_mut().pairing = Some(pairing);
            });
            Ok(json!({
                "qr_b64": b64_encode(&qr.encode().map_err(|e| format!("qr:{e}"))?),
                "rid_b64": b64_encode(&qr.rid),
                "relays": relays,
            })
            .to_string())
        }
        "tether_on_msg1" => {
            let now_ms = now_of(req)?;
            let msg1 = b64_decode(req, "msg1_b64")?;
            let msg2 = with_pairing(|p| p.on_msg1(&msg1, now_ms).map_err(pairing_err))?;
            Ok(json!({ "msg2_b64": b64_encode(&msg2) }).to_string())
        }
        "tether_on_msg3" => {
            let now_ms = now_of(req)?;
            let msg3 = b64_decode(req, "msg3_b64")?;
            with_pairing(|p| p.on_msg3(&msg3, now_ms).map_err(pairing_err))?;
            Ok(json!({ "ok": true }).to_string())
        }
        "tether_on_frame1" => {
            let now_ms = now_of(req)?;
            let frame1 = b64_decode(req, "frame1_b64")?;
            let SasPrompt {
                digits,
                peer_fingerprint,
            } = with_pairing(|p| p.on_frame1(&frame1, now_ms).map_err(pairing_err))?;
            Ok(json!({ "digits": digits, "fingerprint": peer_fingerprint }).to_string())
        }
        "tether_on_user_confirmed" => {
            let now_ms = now_of(req)?;
            let ack = with_pairing(|p| p.on_user_confirmed(now_ms).map_err(pairing_err))?;
            Ok(json!({ "ack_b64": ack.map(|a| b64_encode(&a)) }).to_string())
        }
        "tether_on_approval" => {
            let now_ms = now_of(req)?;
            let approval = b64_decode(req, "approval_b64")?;
            let ack = with_pairing(|p| p.on_approval(&approval, now_ms).map_err(pairing_err))?;
            Ok(json!({ "ack_b64": ack.map(|a| b64_encode(&a)) }).to_string())
        }
        "tether_poll" => {
            let now_ms = now_of(req)?;
            with_pairing(|p| p.poll(now_ms).map_err(pairing_err))?;
            Ok(json!({ "ok": true }).to_string())
        }
        "tether_pins" => {
            let now_ms = now_of(req)?;
            let pins = with_pairing(|p| Ok(p.pins().cloned()))?;
            Ok(match pins {
                Some(pins) => json!({ "pins": pins_json(&pins, now_ms) }).to_string(),
                None => json!({ "pins": serde_json::Value::Null }).to_string(),
            })
        }
        "tether_confirm_session" => {
            let now_ms = now_of(req)?;
            with_pairing(|p| {
                p.pins_mut()
                    .ok_or("no pins to confirm")?
                    .confirm_session(now_ms)
                    .map_err(pairing_err)
            })?;
            Ok(json!({ "ok": true }).to_string())
        }
        "tether_session_init" => {
            let (msg1, hs) = TETHER.with(|cell| {
                let mut state = cell.borrow_mut();
                let pairing = state.pairing.as_mut().ok_or("no active pairing")?;
                let pins = pairing.pins().ok_or("pins not committed")?;
                if pins.state(now_of(req)?) == PinState::Expired {
                    return Err("pairing_failed:Phase".into());
                }
                let prologue = session_prologue(
                    SUITE_V1,
                    pins.pairing_id.expose(),
                    pins.session_rid.expose(),
                );
                let (hs, msg1) =
                    session_initiator(&pins.phone_static, &prologue).map_err(pairing_err)?;
                Ok::<(Vec<u8>, snow::HandshakeState), String>((msg1, hs))
            })?;
            TETHER.with(|cell| {
                cell.borrow_mut().session_hs = Some(hs);
            });
            Ok(json!({ "session_msg1_b64": b64_encode(&msg1) }).to_string())
        }
        "tether_session_init_pins" => {
            // Session phase outside the pairing tab: the background or
            // popup rebuilds the initiator from the persisted pins
            // alone (the tab's ceremony state is gone).
            let pins = req.get("pins").ok_or("missing pins")?;
            let pairing_id: [u8; 16] = b64_decode(pins, "pairing_id_b64")?
                .try_into()
                .map_err(|_| "pairing_id_b64 must be 16 bytes".to_string())?;
            let session_rid: [u8; 16] = b64_decode(pins, "session_rid_b64")?
                .try_into()
                .map_err(|_| "session_rid_b64 must be 16 bytes".to_string())?;
            let phone_static: [u8; 32] = b64_decode(pins, "phone_static_b64")?
                .try_into()
                .map_err(|_| "phone_static_b64 must be 32 bytes".to_string())?;
            let prologue = session_prologue(SUITE_V1, &pairing_id, &session_rid);
            let (hs, msg1) = session_initiator(&phone_static, &prologue).map_err(pairing_err)?;
            TETHER.with(|cell| {
                cell.borrow_mut().session_hs = Some(hs);
            });
            Ok(json!({ "session_msg1_b64": b64_encode(&msg1) }).to_string())
        }
        "tether_session_recv" => {
            let msg2 = b64_decode(req, "msg_b64")?;
            let hs = TETHER
                .with(|cell| cell.borrow_mut().session_hs.take())
                .ok_or("no pending session handshake")?;
            let transport = complete_initiator(hs, &msg2).map_err(|e| format!("snow:{e}"))?;
            TETHER.with(|cell| {
                cell.borrow_mut().session = Some(transport);
            });
            Ok(json!({ "ok": true }).to_string())
        }
        "tether_session_seal" => {
            let plaintext = b64_decode(req, "plaintext_b64")?;
            seal_session(&plaintext)
        }
        "tether_session_open" => {
            let frame = b64_decode(req, "frame_b64")?;
            open_session(&frame)
        }
        "tether_finish" => {
            with_pairing(|p| p.finish().map_err(pairing_err))?;
            reset();
            Ok(json!({ "ok": true }).to_string())
        }
        _ => Err(format!("unknown op: {op}")),
    }
}

fn with_session<T>(
    f: impl FnOnce(&mut snow::TransportState) -> Result<T, String>,
) -> Result<T, String> {
    TETHER.with(|cell| {
        let mut state = cell.borrow_mut();
        let session = state.session.as_mut().ok_or("no open session")?;
        f(session)
    })
}

fn seal_session(plaintext: &[u8]) -> Result<String, String> {
    let frame = with_session(|s| {
        let mut buf = vec![0u8; plaintext.len() + 128];
        let n = s
            .write_message(plaintext, &mut buf)
            .map_err(|e| format!("snow:{e}"))?;
        buf.truncate(n);
        Ok(buf)
    })?;
    Ok(json!({ "frame_b64": b64_encode(&frame) }).to_string())
}

fn open_session(frame: &[u8]) -> Result<String, String> {
    let plaintext = with_session(|s| {
        let mut buf = vec![0u8; frame.len()];
        let n = s
            .read_message(frame, &mut buf)
            .map_err(|e| format!("snow:{e}"))?;
        buf.truncate(n);
        Ok(buf)
    })?;
    Ok(json!({ "plaintext_b64": b64_encode(&plaintext) }).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use baluard_tether::TetherIdentityKey;
    use baluard_tether::ceremony::PhonePairing;
    use baluard_tether::params::session_prologue;
    use baluard_tether::qr::QrPayload;
    use baluard_tether::session::{complete_responder, session_responder};

    const EXT_SEED: [u8; 32] = [0xa5; 32];
    const PHONE_STATIC: [u8; 32] = [0x5a; 32];

    fn call(op: &str, payload: serde_json::Value) -> Result<serde_json::Value, String> {
        let out = handle_tether_op(op, &payload)?;
        serde_json::from_str(&out).map_err(|e| format!("payload json: {e}"))
    }

    fn b64(bytes: &[u8]) -> String {
        b64_encode(bytes)
    }

    fn unb64(value: &serde_json::Value, field: &str) -> Vec<u8> {
        b64_decode(value, field).expect(field)
    }

    /// Drives the full ceremony through the op surface with a native
    /// phone on the other side, returning the phone and its pin.
    fn pair_via_ops(
        now: u64,
    ) -> (
        baluard_tether::ceremony::PhonePin,
        baluard_tether::ceremony::PhonePairing,
    ) {
        let qr = call(
            "tether_pairing_begin",
            json!({
                "relays": ["wss://relay.example.com"],
                "now_ms": now,
                "ident_seed_b64": b64(&EXT_SEED),
            }),
        )
        .unwrap();
        let qr_bytes = unb64(&qr, "qr_b64");
        let qr = QrPayload::decode(&qr_bytes).unwrap();
        let (mut phone, msg1) = PhonePairing::start_with_static(
            qr,
            TetherIdentityKey::from_seed([9u8; 32]),
            &PHONE_STATIC,
            now,
        )
        .unwrap();

        let msg2 = unb64(
            &call(
                "tether_on_msg1",
                json!({ "msg1_b64": b64(&msg1), "now_ms": now + 10 }),
            )
            .unwrap(),
            "msg2_b64",
        );
        let (msg3, _prompt) = phone.on_msg2(&msg2, now + 20).unwrap();
        call(
            "tether_on_msg3",
            json!({ "msg3_b64": b64(&msg3), "now_ms": now + 30 }),
        )
        .unwrap();

        let frame1 = phone.frame1(now + 40).unwrap();
        let prompt = call(
            "tether_on_frame1",
            json!({ "frame1_b64": b64(&frame1), "now_ms": now + 50 }),
        )
        .unwrap();
        let digits = prompt
            .get("digits")
            .and_then(|v| v.as_str())
            .expect("digits");
        assert_eq!(digits.len(), 13); // "NNNNNN NNNNNN"

        // Extension confirms first: the ack waits for the phone approval.
        let confirmed = call("tether_on_user_confirmed", json!({ "now_ms": now + 70 })).unwrap();
        assert!(confirmed.get("ack_b64").unwrap().is_null());
        let approval = phone.on_user_confirmed(now + 60).unwrap();
        let ack = unb64(
            &call(
                "tether_on_approval",
                json!({ "approval_b64": b64(&approval), "now_ms": now + 80 }),
            )
            .unwrap(),
            "ack_b64",
        );
        let pin = phone.on_ack(&ack, now + 90).unwrap();

        let pins = call("tether_pins", json!({ "now_ms": now + 90 })).unwrap();
        assert_eq!(pins["pins"]["state"], "tentative");
        (pin, phone)
    }

    #[test]
    fn pairing_op_sequence_pairs_and_pins() {
        let (pin, _phone) = pair_via_ops(1_000);
        let pins = call("tether_pins", json!({ "now_ms": 1_090 })).unwrap();
        assert_eq!(
            pins["pins"]["pairing_id_b64"],
            json!(b64(pin.pairing_id.expose()))
        );
        assert_eq!(
            pins["pins"]["session_rid_b64"],
            json!(b64(pin.session_rid.expose()))
        );
    }

    #[test]
    fn session_ops_seal_and_open_both_directions() {
        let (pin, _phone) = pair_via_ops(2_000);
        let now = 2_100;

        let init = call("tether_session_init", json!({ "now_ms": now })).unwrap();
        let session_msg1 = unb64(&init, "session_msg1_b64");

        let prologue =
            session_prologue(SUITE_V1, pin.pairing_id.expose(), pin.session_rid.expose());
        let responder = session_responder(&PHONE_STATIC, &prologue).unwrap();
        let (mut pair, _hash) = complete_responder(responder, &session_msg1).unwrap();
        call("tether_session_recv", json!({ "msg_b64": b64(&pair.msg2) })).unwrap();

        let sealed = call(
            "tether_session_seal",
            json!({ "plaintext_b64": b64(b"get /ciphers") }),
        )
        .unwrap();
        let frame = unb64(&sealed, "frame_b64");
        assert_eq!(phone_read(&mut pair, &frame), b"get /ciphers");

        let reply_frame = phone_write(&mut pair, b"rows:[]");
        let reply = call(
            "tether_session_open",
            json!({ "frame_b64": b64(&reply_frame) }),
        )
        .unwrap();
        assert_eq!(unb64(&reply, "plaintext_b64"), b"rows:[]");

        call("tether_confirm_session", json!({ "now_ms": now })).unwrap();
        let pins = call("tether_pins", json!({ "now_ms": now })).unwrap();
        assert_eq!(pins["pins"]["state"], "final");
    }

    fn phone_read(pair: &mut baluard_tether::session::TransportStatePair, frame: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; frame.len()];
        let n = pair.phone.read_message(frame, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    fn phone_write(
        pair: &mut baluard_tether::session::TransportStatePair,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut buf = vec![0u8; plaintext.len() + 128];
        let n = pair.phone.write_message(plaintext, &mut buf).unwrap();
        buf.truncate(n);
        buf
    }

    #[test]
    fn ops_before_begin_fail_cleanly() {
        assert!(
            call("tether_on_msg1", json!({ "msg1_b64": "", "now_ms": 1 }))
                .unwrap_err()
                .contains("no active pairing")
        );
        assert!(
            call("tether_poll", json!({ "now_ms": 1 }))
                .unwrap_err()
                .contains("no active pairing")
        );
    }

    #[test]
    fn finish_then_reset_kills_the_state() {
        let _ = pair_via_ops(3_000);
        call("tether_finish", json!({})).unwrap();
        assert!(
            call("tether_poll", json!({ "now_ms": 3_100 }))
                .unwrap_err()
                .contains("no active pairing")
        );
    }
}
