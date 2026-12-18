//! End-to-end pairing ceremony tests plus the certified note's
//! implementation-gate tests: the MITM-grind e2e (pass 3) and the
//! budget/TTL/skew/length matrices from step 11.
//!
//! Signed transport frames (frame 1, approval, ack) cross these tests
//! as plaintext between the ceremony calls; the core exposes
//! `seal`/`open` for the Noise transport that carries them on the wire,
//! and the happy-path test exercises that channel end to end.

use baluard_tether::QrPayload;
use baluard_tether::ceremony::PinState;
use baluard_tether::ceremony::{ExtensionPairing, PhonePairing};
use baluard_tether::frames;
use baluard_tether::keys::{CeremonyRid, PairingError, TetherIdentityKey, TetherPairingSecret};
use baluard_tether::params::{CEREMONY_TTL_MS, EXT_ALG_ED25519, SUITE_V1, session_prologue};
use baluard_tether::sas::sas_digits;
use baluard_tether::session;

const RID: [u8; 16] = [1u8; 16];
const SECRET: [u8; 16] = [2u8; 16];
const PHONE_SEED: [u8; 32] = [9u8; 32];
const EXT_SEED: [u8; 32] = [8u8; 32];
const PHONE_STATIC: [u8; 32] = [11u8; 32];

fn relay_list() -> Vec<String> {
    vec!["wss://relay.example/tether".to_string()]
}

fn ext_identity() -> TetherIdentityKey {
    TetherIdentityKey::from_seed(EXT_SEED)
}

fn phone_identity() -> TetherIdentityKey {
    TetherIdentityKey::from_seed(PHONE_SEED)
}

fn qr_for(ext: &TetherIdentityKey) -> QrPayload {
    QrPayload::new_ed25519(RID, SECRET, relay_list(), ext.public_bytes())
}

fn begin_extension(now: u64) -> (ExtensionPairing, QrPayload) {
    ExtensionPairing::begin(
        CeremonyRid::new(RID),
        TetherPairingSecret::new(SECRET),
        relay_list(),
        ext_identity(),
        now,
    )
    .unwrap()
}

fn start_phone(qr: &QrPayload, now: u64) -> (PhonePairing, Vec<u8>) {
    PhonePairing::start_with_static(qr.clone(), phone_identity(), &PHONE_STATIC, now).unwrap()
}

/// Drives the ceremony through frame 1 and both confirmations, and
/// returns the parties plus the ack bytes.
fn pair_through_ack(now: u64) -> (PhonePairing, ExtensionPairing) {
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);

    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _prompt) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();

    let frame1 = phone.frame1(now + 40).unwrap();
    let _ext_prompt = ext.on_frame1(&frame1, now + 50).unwrap();

    let approval = phone.on_user_confirmed(now + 60).unwrap();
    ext.on_user_confirmed(now + 70).unwrap();
    let ack = ext.on_approval(&approval, now + 80).unwrap().unwrap();
    phone.on_ack(&ack, now + 90).unwrap();
    (phone, ext)
}

#[test]
fn full_pairing_happy_path_with_pins_and_nk_session() {
    let now = 1_000_000;
    let (mut phone, mut ext) = pair_through_ack(now);

    let pin = phone.pin().expect("phone pin committed after ack");
    assert_eq!(pin.ext_alg, EXT_ALG_ED25519);
    assert_eq!(pin.ext_key, qr_for(&ext_identity()).ext_key);
    assert_eq!(phone.sas(), ext.sas());
    assert_eq!(phone.sas().len(), 13);

    let pins_static = ext.pins().unwrap().phone_static;
    assert_eq!(pins_static, baluard_tether::x25519_public(&PHONE_STATIC));
    assert_eq!(
        ext.pins().unwrap().phone_ident,
        phone_identity().public_bytes()
    );
    assert_eq!(
        ext.pins().unwrap().pairing_id.expose(),
        pin.pairing_id.expose()
    );
    assert_eq!(
        ext.pins().unwrap().session_rid.expose(),
        pin.session_rid.expose()
    );

    // Step 9: the extension pins stay tentative until the first NK
    // session succeeds, and they expire after ten minutes.
    assert_eq!(ext.pins().unwrap().state(now + 100), PinState::Tentative);
    assert_eq!(
        ext.pins().unwrap().state(now + 100 + 600_000),
        PinState::Expired
    );
    // The expired tentative pin refuses confirmation: re-pair instead.
    assert!(
        ext.pins_mut()
            .unwrap()
            .confirm_session(now + 100 + 600_000)
            .is_err()
    );

    // Step 10: the NK session runs over the pinned statics with the
    // approval-carried ids in the prologue. The extension initiates and
    // MUST prove its identity with signed frame 1 before any
    // application frame (ADR item 3).
    let prologue = session_prologue(SUITE_V1, pin.pairing_id.expose(), pin.session_rid.expose());
    let (initiator, msg1) = session::session_initiator(&pins_static, &prologue, now + 200).unwrap();
    let mut phone_session = session::PhoneSession::new(
        &PHONE_STATIC,
        &prologue,
        std::sync::Arc::new(std::sync::Mutex::new(Vec::new())),
    )
    .unwrap();
    let msg2 = phone_session.answer(&msg1, now + 200).unwrap();
    let (mut initiator, hash, nonce) = session::complete_initiator_ext(initiator, &msg2).unwrap();
    let sig = ext_identity().sign(&baluard_tether::params::session_frame1_sig_input(
        SUITE_V1,
        &hash,
        baluard_tether::params::ROLE_EXTENSION,
    ));
    let mut frame1 = [0u8; baluard_tether::params::SESSION_FRAME1_LEN];
    frame1[..32].copy_from_slice(&nonce);
    frame1[32..].copy_from_slice(&sig);
    let mut buf = vec![0u8; 65535];
    let out = initiator.write_message(&frame1, &mut buf).unwrap();
    phone_session
        .verify_frame1(
            &buf[..out],
            now + 210,
            EXT_ALG_ED25519,
            &ext_identity().public_bytes(),
        )
        .unwrap();

    let out = initiator.write_message(b"open", &mut buf).unwrap();
    let open_wire = buf[..out].to_vec();
    let opened = phone_session.open(&open_wire).unwrap();
    assert_eq!(opened, b"open");
    let ok_wire = phone_session.seal(b"ok").unwrap();
    let n = initiator.read_message(&ok_wire, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"ok");

    // Step 10 sessions carry the signed frames and application
    // payloads: each side seals, the relay forwards, the peer opens.
    let f1 = phone.seal(b"frame-1-payload").unwrap();
    assert_eq!(ext.open(&f1).unwrap(), b"frame-1-payload");
    let back = ext.seal(b"approval-payload").unwrap();
    assert_eq!(phone.open(&back).unwrap(), b"approval-payload");
    // Sealing before the transport exists is a phase error.
    let (mut fresh_phone, _) = start_phone(&qr_for(&ext_identity()), now);
    assert_eq!(fresh_phone.seal(b"x").unwrap_err(), PairingError::Phase);

    // The first NK session succeeded, so the pins go final.
    ext.pins_mut()
        .unwrap()
        .confirm_session(now + 500_000)
        .unwrap();
    assert_eq!(ext.pins().unwrap().state(now + 700_000), PinState::Final);
}

#[test]
fn mitm_grind_with_secret_and_ext_key_fails_to_match_the_sas() {
    // The attacker holds the QR secret and the stolen extension key,
    // answers the phone as a fake responder, and grinds fresh msg2
    // ephemerals trying to land the SAS the honest extension displays.
    // Zero-length payloads make each candidate cost one X25519 key
    // generation plus the se DH (pairing note Limits). The residual of
    // this loop is 2000 / 10^12.
    let honest_qr = qr_for(&ext_identity());

    let (mut honest_ext, _) = begin_extension(1_000);
    let (mut honest_phone, honest_msg1) = start_phone(&honest_qr, 1_000);
    let honest_msg2 = honest_ext.on_msg1(&honest_msg1, 1_010).unwrap();
    let (honest_msg3, _) = honest_phone.on_msg2(&honest_msg2, 1_020).unwrap();
    honest_ext.on_msg3(&honest_msg3, 1_030).unwrap();
    let honest_sas = honest_ext.sas().to_string();
    let _ = (honest_msg1, honest_msg2, honest_msg3);

    // Each grind candidate is a full fake ceremony: the phone's msg3 is
    // bound to the attacker's msg2 ephemeral, so no byte-level replay
    // across candidates exists. The cost per candidate is one X25519
    // key generation plus the ee/se DH evaluations, exactly the model
    // the pairing note's Limits section prices.
    let attacker_prologue = baluard_tether::params::pairing_prologue(SUITE_V1, &RID, &SECRET);
    let mut matched = 0usize;
    for i in 0..300u64 {
        let attacker_static = [50u8; 32];
        let (mut phone, msg1) = PhonePairing::start_with_static(
            honest_qr.clone(),
            phone_identity(),
            &attacker_static,
            2_000 + i,
        )
        .unwrap();
        let mut hs = baluard_tether::handshake::extension_responder(&attacker_prologue).unwrap();
        let mut buf = vec![0u8; 65535];
        hs.read_message(&msg1, &mut buf).unwrap();
        let m2 = hs.write_message(&[], &mut buf).unwrap();
        let fake_msg2 = buf[..m2].to_vec();
        let (msg3, _) = phone.on_msg2(&fake_msg2, 2_000 + i + 10).unwrap();
        hs.read_message(&msg3, &mut buf).unwrap();
        let hash: [u8; 32] = hs
            .get_handshake_hash()
            .try_into()
            .expect("blake2s hash is 32 bytes");
        if sas_digits(&hash, SUITE_V1) == honest_sas {
            matched += 1;
        }
    }
    assert_eq!(matched, 0, "grind must not find the honest SAS");
}

#[test]
fn three_bad_msg2s_exhaust_the_phone_budget() {
    let now = 1_000;
    let (_ext, qr) = begin_extension(now);
    let (mut phone, _msg1) = start_phone(&qr, now);
    let junk = vec![0xABu8; 48];
    for i in 0..3 {
        let err = phone.on_msg2(&junk, now + 10 + i).unwrap_err();
        assert_eq!(err, PairingError::TagFailure);
    }
    assert!(phone.is_failed());
    assert_eq!(
        phone.on_msg2(&junk, now + 20),
        Err(PairingError::Phase),
        "a failed ceremony refuses further input"
    );
}

#[test]
fn junk_msg3s_exhaust_the_extension_budget() {
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    let _ = msg3;
    for i in 0..3u64 {
        let junk = vec![0x41u8; 10 + i as usize];
        assert_eq!(
            ext.on_msg3(&junk, now + 30 + i).unwrap_err(),
            PairingError::TagFailure
        );
    }
    assert!(ext.is_failed());
    assert_eq!(ext.attempts_left(), 0);
}

#[test]
fn nonempty_handshake_payloads_are_length_violations_on_every_message() {
    // B7: the zero-length payload rule (note step 4/5) is enforced per
    // message with a budget burn each time.
    let now = 10_000_000;
    let prologue = baluard_tether::params::pairing_prologue(SUITE_V1, &RID, &SECRET);

    // msg1 with a payload: valid hash chain, payload bytes present.
    let (mut ext, _qr) = begin_extension(now);
    let mut hs = baluard_tether::handshake::phone_initiator(&prologue, &PHONE_STATIC).unwrap();
    let mut buf = vec![0u8; 65535];
    let n = hs.write_message(b"A payload", &mut buf).unwrap();
    let err = ext.on_msg1(&buf[..n], now + 10).unwrap_err();
    assert_eq!(err, PairingError::LengthViolation);
    assert_eq!(ext.attempts_left(), 2);

    // msg2 with a payload: the fake responder answers with payload.
    let (mut phone, msg1) = start_phone(&qr_for(&ext_identity()), now);
    let mut fake = baluard_tether::handshake::extension_responder(&prologue).unwrap();
    let n1 = fake.read_message(&msg1, &mut buf).unwrap();
    assert_eq!(n1, 0);
    let n2 = fake.write_message(b"B payload", &mut buf).unwrap();
    let err = phone.on_msg2(&buf[..n2], now + 20).unwrap_err();
    assert_eq!(err, PairingError::LengthViolation);
    assert_eq!(phone.attempts_left(), 2);

    // msg3 with a payload: the fake phone completes with payload.
    let (mut ext2, qr2) = begin_extension(now + 1_000_000);
    let mut fake_phone =
        baluard_tether::handshake::phone_initiator(&prologue, &PHONE_STATIC).unwrap();
    let n = fake_phone.write_message(&[], &mut buf).unwrap();
    let msg2 = ext2.on_msg1(&buf[..n], now + 1_000_010).unwrap();
    let _ = qr2;
    let n = fake_phone.read_message(&msg2, &mut buf).unwrap();
    assert_eq!(n, 0);
    let n = fake_phone.write_message(b"C payload", &mut buf).unwrap();
    let err = ext2.on_msg3(&buf[..n], now + 1_000_020).unwrap_err();
    assert_eq!(err, PairingError::LengthViolation);
    assert_eq!(ext2.attempts_left(), 2);
}

#[test]
fn fresh_responder_ephemeral_per_msg1() {
    // Two ext instances answering the same msg1 must produce different
    // msg2 bytes: the msg2 ephemeral is fresh per connection.
    let now = 10_000_000;
    let (mut ext_a, qr) = begin_extension(now);
    let (mut ext_b, _) = begin_extension(now);
    let (phone, msg1) = start_phone(&qr, now);
    let _ = phone;
    let m2a = ext_a.on_msg1(&msg1, now + 10).unwrap();
    let m2b = ext_b.on_msg1(&msg1, now + 10).unwrap();
    assert_ne!(m2a, m2b);
}

#[test]
fn out_of_order_inputs_return_phase_without_burning() {
    let now = 10_000_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();

    // frame1 before msg3.
    let f1 = phone.frame1(now + 30).unwrap();
    assert_eq!(ext.on_frame1(&f1, now + 30), Err(PairingError::Phase));
    assert_eq!(ext.attempts_left(), 3);

    ext.on_msg3(&msg3, now + 40).unwrap();
    // approval before frame1.
    let approval = phone.on_user_confirmed(now + 50).unwrap();
    assert_eq!(
        ext.on_approval(&approval, now + 50),
        Err(PairingError::Phase)
    );
    assert_eq!(ext.attempts_left(), 3);
    let _ = ext.on_frame1(&f1, now + 60).unwrap();

    // Double ack and post-pairing msg2 on the phone.
    ext.on_user_confirmed(now + 70).unwrap();
    let ack = ext.on_approval(&approval, now + 80).unwrap().unwrap();
    phone.on_ack(&ack, now + 90).unwrap();
    assert!(phone.is_paired());
    assert_eq!(phone.on_ack(&ack, now + 95), Err(PairingError::Phase));
    let m2b = ext.on_msg1(&msg1, now + 100).unwrap_err();
    let _ = m2b;
}

#[test]
fn frame1_timestamp_skew_is_a_budget_violation() {
    let now = 10_000_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();

    // One hour past the allowed 30-second skew.
    for i in 0..3 {
        let frame1 = phone.frame1(now + 3_600_000 + i).unwrap();
        assert!(ext.on_frame1(&frame1, now + 100).is_err());
    }
    assert!(ext.is_failed());
}

#[test]
fn forged_approval_without_the_phone_key_is_refused() {
    let now = 10_000_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    ext.on_user_confirmed(now + 60).unwrap();

    // The attacker holds the secret and the extension key, but the
    // approval carries the phone identity signature.
    let impostor = TetherIdentityKey::from_seed([99u8; 32]);
    let forged = frames::seal_approval(
        &impostor,
        SUITE_V1,
        EXT_ALG_ED25519,
        &[0u8; 32],
        &RID,
        &qr.ext_key,
        &[3u8; 16],
        &[4u8; 16],
    );
    assert!(ext.on_approval(&forged.encode(), now + 70).is_err());
    assert_eq!(ext.pins(), None);
}

#[test]
fn ack_waits_for_the_extension_user_until_the_ttl() {
    // B2 regression: the ack waits on a human confirming the
    // extension's SAS screen, so a slow-but-valid ack inside the TTL
    // still pairs.
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    let approval = phone.on_user_confirmed(now + 60).unwrap();
    ext.on_user_confirmed(now + 70).unwrap();
    let ack = ext
        .on_approval(&approval, now + CEREMONY_TTL_MS - 2_000)
        .unwrap()
        .unwrap();
    phone.on_ack(&ack, now + CEREMONY_TTL_MS - 1_000).unwrap();
    assert!(phone.is_paired());
}

#[test]
fn missing_ack_kills_the_phone_at_the_ttl_via_poll() {
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let m2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (m3, _) = phone.on_msg2(&m2, now + 20).unwrap();
    ext.on_msg3(&m3, now + 30).unwrap();
    let f1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&f1, now + 50).unwrap();
    let _approval = phone.on_user_confirmed(now + 60).unwrap();
    ext.on_user_confirmed(now + 70).unwrap();
    // The extension never sends the ack: poll surfaces the TTL death
    // without any message arriving (B5).
    assert_eq!(
        phone.poll(now + CEREMONY_TTL_MS),
        Err(PairingError::TtlExpired)
    );
    assert!(phone.is_failed());
    assert_eq!(phone.pin(), None);
}

#[test]
fn second_msg1_on_a_live_rid_is_rejected_as_an_attempt() {
    let now = 10_000_000;
    let (mut ext, qr) = begin_extension(now);
    let (phone, msg1) = start_phone(&qr, now);
    ext.on_msg1(&msg1, now + 10).unwrap();
    assert!(ext.on_msg1(&msg1, now + 20).is_err());
    assert_eq!(ext.attempts_left(), 2);
    let _ = phone;
}

#[test]
fn phone_ttl_expiry_is_terminal() {
    let now = 1_000;
    let (_ext, qr) = begin_extension(now);
    let (mut phone, _msg1) = start_phone(&qr, now);
    assert_eq!(
        phone.on_msg2(&[0u8; 48], now + CEREMONY_TTL_MS),
        Err(PairingError::TtlExpired)
    );
    assert!(phone.is_failed());
}

#[test]
fn phone_per_message_timeout_burns_budget() {
    let now = 1_000;
    let (_ext, qr) = begin_extension(now);
    let (mut phone, _msg1) = start_phone(&qr, now);
    let err = phone.on_msg2(&[0u8; 48], now + 11_000).unwrap_err();
    assert_eq!(err, PairingError::Timeout);
    assert_eq!(phone.attempts_left(), 2);
}

#[test]
fn dropped_ack_leaves_tentative_pins_and_no_phone_pin() {
    // The benign direction from the pinning section: the phone never
    // sees the ack, so it pins nothing; the extension that never
    // received the approval pins nothing either. Only an acked phone
    // and a confirmed extension pair up.
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();

    // The phone confirms but the extension has not; the approval is
    // held, no ack exists, and the phone pins nothing.
    let approval = phone.on_user_confirmed(now + 60).unwrap();
    let held = ext.on_approval(&approval, now + 70).unwrap();
    assert!(held.is_none(), "ack held until the extension confirms");
    assert_eq!(phone.pin(), None);
    assert_eq!(ext.pins(), None);

    // The extension confirms now; the held approval releases the ack.
    let ack = ext.on_user_confirmed(now + 80).unwrap().unwrap();
    assert_eq!(ext.pins().unwrap().state(now + 90), PinState::Tentative);
    phone.on_ack(&ack, now + 95).unwrap();
    assert!(phone.is_paired());
    assert_eq!(phone.pin().unwrap().ext_key, qr.ext_key);
}

#[test]
fn approval_bound_to_the_frame1_identity() {
    // An impostor holding the QR secret and the extension key signs a
    // structurally valid approval over its OWN identity with fresh
    // pairing/session ids: the identity binding to frame 1 rejects it
    // as a signature burn before the approval ever verifies, so no
    // pins form and the relay session ids the impostor chose are dead.
    let now = 10_000_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    ext.on_user_confirmed(now + 60).unwrap();

    let impostor = TetherIdentityKey::from_seed([99u8; 32]);
    let approval = frames::seal_approval(
        &impostor,
        SUITE_V1,
        EXT_ALG_ED25519,
        &[0u8; 32],
        &RID,
        &qr.ext_key,
        &[7u8; 16],
        &[8u8; 16],
    );
    let err = ext.on_approval(&approval.encode(), now + 70).unwrap_err();
    assert_eq!(err, PairingError::Signature);
    assert_eq!(ext.pins(), None);
    assert_eq!(ext.attempts_left(), 2);
}

#[test]
fn unconfirmed_sas_screens_die_at_the_ttl_via_poll() {
    // N2: both AwaitingUser phases die at the TTL from a timer, so a
    // user who walks away frees the relay registration.
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();

    assert_eq!(
        phone.poll(now + CEREMONY_TTL_MS),
        Err(PairingError::TtlExpired)
    );
    assert!(phone.is_failed());
    assert_eq!(
        ext.poll(now + CEREMONY_TTL_MS),
        Err(PairingError::TtlExpired)
    );
    assert!(ext.is_failed());
}

#[test]
fn msg1_replay_after_the_ack_is_absorbed() {
    // N1 end to end: a relay replaying the captured msg1 after a
    // completed pairing cannot degrade the pins.
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    let approval = phone.on_user_confirmed(now + 60).unwrap();
    ext.on_user_confirmed(now + 70).unwrap();
    let ack = ext.on_approval(&approval, now + 80).unwrap().unwrap();
    phone.on_ack(&ack, now + 90).unwrap();

    for _ in 0..3 {
        assert_eq!(ext.on_msg1(&msg1, now + 100), Err(PairingError::Phase));
    }
    assert!(ext.is_paired());
    assert!(ext.pins().is_some());
}

#[test]
fn finish_deletes_the_ceremony_transport_state() {
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    let approval = phone.on_user_confirmed(now + 60).unwrap();
    ext.on_user_confirmed(now + 70).unwrap();
    let ack = ext.on_approval(&approval, now + 80).unwrap().unwrap();
    phone.on_ack(&ack, now + 90).unwrap();

    phone.finish().unwrap();
    ext.finish().unwrap();
    assert_eq!(phone.seal(b"x").unwrap_err(), PairingError::Phase);
    assert_eq!(ext.seal(b"x").unwrap_err(), PairingError::Phase);
}

#[test]
fn confirmed_phase_dies_at_the_ttl_via_poll() {
    // N2 residual: the extension confirmed first and the approval is
    // still in flight; the Confirmed hold dies at the TTL too.
    let now = 1_000;
    let (mut ext, qr) = begin_extension(now);
    let (mut phone, msg1) = start_phone(&qr, now);
    let msg2 = ext.on_msg1(&msg1, now + 10).unwrap();
    let (msg3, _) = phone.on_msg2(&msg2, now + 20).unwrap();
    ext.on_msg3(&msg3, now + 30).unwrap();
    let frame1 = phone.frame1(now + 40).unwrap();
    ext.on_frame1(&frame1, now + 50).unwrap();
    ext.on_user_confirmed(now + 60).unwrap();
    assert_eq!(
        ext.poll(now + CEREMONY_TTL_MS),
        Err(PairingError::TtlExpired)
    );
    assert!(ext.is_failed());
    let _ = phone;
}
