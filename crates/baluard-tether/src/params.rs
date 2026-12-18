//! Byte-level constants and signature-input builders shared by every
//! tether surface. The formats follow ADR 0114 Appendix A item 3 and the
//! certified pairing note, steps 3, 7 and 9.

/// Pairing ceremony Noise pattern: the phone initiates, the extension
/// responds with no Noise static of its own.
pub const CEREMONY_PATTERN: &str = "Noise_XN_25519_ChaChaPoly_BLAKE2s";

/// Production session Noise pattern against the pinned statics.
pub const SESSION_PATTERN: &str = "Noise_NK_25519_ChaChaPoly_BLAKE2s";

/// Protocol suite id: XN ceremony plus NK sessions over 25519 /
/// ChaChaPoly / BLAKE2s, first revision.
pub const SUITE_V1: u8 = 1;

/// Wire protocol version carried in the QR payload.
pub const QR_PROTOCOL_VERSION: u64 = 1;

/// Context strings. The pairing note fixes `pair`; ADR item 3 fixes
/// `device-auth` for production-session frame 1.
pub const PROTOCOL_CONTEXT: &[u8] = b"baluard-tether/v1";
pub const PAIRING_CONTEXT: &[u8] = b"baluard-tether/v1/pair";
pub const DEVICE_AUTH_CONTEXT: &[u8] = b"baluard-tether/v1/device-auth";

/// Role bytes follow ADR item 3.
pub const ROLE_EXTENSION: u8 = 0x01;
pub const ROLE_PHONE: u8 = 0x02;

/// Purpose bytes inside the pairing context (pairing note steps 7 and 9).
pub const PURPOSE_PHONE_FRAME1: u8 = 0x01;
pub const PURPOSE_PHONE_APPROVAL: u8 = 0x02;
pub const PURPOSE_EXTENSION_ACK: u8 = 0x03;

/// Identity/signature algorithm ids (ADR item 3 suite-id space; the QR
/// `ext_alg` field carries the same values).
pub const EXT_ALG_ED25519: u8 = 0x01;
pub const EXT_ALG_P256: u8 = 0x02;

/// Attempt budget per side (pairing note step 11; ADR item 13's bounded
/// attempt budget).
pub const ATTEMPT_BUDGET: u8 = 3;
/// Hard stop per expected handshake message (pairing note step 11).
pub const PER_MESSAGE_TIMEOUT_MS: u64 = 10_000;
/// Extension-authoritative hard stop over the whole dialog phase
/// (pairing note step 8).
pub const CEREMONY_TTL_MS: u64 = 120_000;
/// Frame-1 timestamp skew (ADR item 11).
pub const TIMESTAMP_SKEW_MS: u64 = 30_000;
/// Tentative extension pins expire after 10 minutes without a
/// successful first NK session (pairing note step 9).
pub const TENTATIVE_PIN_TTL_MS: u64 = 600_000;
/// HKDF info label for the SAS derivation (pairing note step 8).
pub const SAS_LABEL: &[u8] = b"baluard-tether/v1/sas";

/// Identity public-key lengths (pairing note step 1): Ed25519 keys are
/// 32-byte RFC 8032 values; P-256 keys are 65-byte uncompressed SEC1
/// values.
pub const ED25519_KEY_LEN: usize = 32;
pub const P256_KEY_LEN: usize = 65;

/// 1-byte length prefix over a context string, per ADR item 3.
pub fn len_prefixed(context: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(context.len() + 1);
    out.push(context.len() as u8);
    out.extend_from_slice(context);
    out
}

/// Ceremony handshake prologue: the QR secret enters here and nowhere
/// else. It never mixes into keys; Noise only confirms identical
/// prologues and feeds `h`.
pub fn pairing_prologue(suite: u8, rid: &[u8; 16], secret: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROTOCOL_CONTEXT.len() + 1 + 4 + 32);
    out.extend_from_slice(PROTOCOL_CONTEXT);
    out.push(suite);
    out.extend_from_slice(b"pair");
    out.extend_from_slice(rid);
    out.extend_from_slice(secret);
    out
}

/// NK session prologue (ADR item 2): pairing and rendezvous ids bind the
/// session; the relay URL is deliberately excluded.
pub fn session_prologue(suite: u8, pairing_id: &[u8; 16], rendezvous_id: &[u8; 16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROTOCOL_CONTEXT.len() + 1 + 32);
    out.extend_from_slice(PROTOCOL_CONTEXT);
    out.push(suite);
    out.extend_from_slice(pairing_id);
    out.extend_from_slice(rendezvous_id);
    out
}

/// Session transport frame 1 carries exactly `nonce echo ||
/// signature` (ADR item 3); the signature is Ed25519 for suite 1.
pub const SESSION_FRAME1_LEN: usize = 32 + 64;
/// Session msg1 payload: `version || unix-ms` (ADR item 3).
pub const SESSION_MSG1_LEN: usize = 1 + 8;
/// Length of the fresh CSPRNG nonce the responder mints into msg2 and
/// the initiator echoes at counter 0.
pub const SESSION_NONCE_LEN: usize = 32;
/// Hard deadline from msg2 to the extension's frame 1 (ADR item 3).
pub const SESSION_FRAME1_DEADLINE_MS: u64 = 10_000;
/// Seen-msg1 ephemeral cache window (ADR item 3).
pub const SESSION_EPHEMERAL_TTL_MS: u64 = 60_000;
/// Bound on the ephemeral cache so a flood prunes instead of growing.
pub const SESSION_EPHEMERAL_CACHE_MAX: usize = 256;

/// Session transport frame 1 signature input (ADR item 3): fixed
/// context, initiator role tag, suite and the Noise handshake hash.
/// The nonce echo is checked separately against the msg2 payload.
pub fn session_frame1_sig_input(suite: u8, handshake_hash: &[u8; 32], role: u8) -> Vec<u8> {
    let mut out = len_prefixed(DEVICE_AUTH_CONTEXT);
    out.push(role);
    out.push(suite);
    out.extend_from_slice(handshake_hash);
    out
}

/// Frame 1 signature input (pairing note step 7). `timestamp` rides as
/// big-endian unix-ms.
#[allow(clippy::too_many_arguments)]
pub fn frame1_sig_input(
    suite: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    phone_ident: &[u8],
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut out = len_prefixed(PAIRING_CONTEXT);
    out.push(ROLE_PHONE);
    out.push(PURPOSE_PHONE_FRAME1);
    out.push(suite);
    out.extend_from_slice(handshake_hash);
    out.extend_from_slice(rid);
    out.extend_from_slice(ext_key);
    out.extend_from_slice(phone_ident);
    out.extend_from_slice(&timestamp_ms.to_be_bytes());
    out
}

/// Phone approval frame signature input (pairing note step 9). The
/// phone-minted `pairing_id` and `session_rid` arrive authenticated, so
/// the NK session prologue parameters cannot be swapped on the wire.
#[allow(clippy::too_many_arguments)]
pub fn approval_sig_input(
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    phone_ident: &[u8],
    pairing_id: &[u8; 16],
    session_rid: &[u8; 16],
) -> Vec<u8> {
    let mut out = len_prefixed(PAIRING_CONTEXT);
    out.push(ROLE_PHONE);
    out.push(PURPOSE_PHONE_APPROVAL);
    out.push(suite);
    out.push(ext_alg);
    out.extend_from_slice(handshake_hash);
    out.extend_from_slice(rid);
    out.extend_from_slice(ext_key);
    out.extend_from_slice(phone_ident);
    out.extend_from_slice(pairing_id);
    out.extend_from_slice(session_rid);
    out
}

/// Extension ack frame signature input (pairing note step 9).
#[allow(clippy::too_many_arguments)]
pub fn ack_sig_input(
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    phone_ident: &[u8],
    pairing_id: &[u8; 16],
    session_rid: &[u8; 16],
) -> Vec<u8> {
    let mut out = len_prefixed(PAIRING_CONTEXT);
    out.push(ROLE_EXTENSION);
    out.push(PURPOSE_EXTENSION_ACK);
    out.push(suite);
    out.push(ext_alg);
    out.extend_from_slice(handshake_hash);
    out.extend_from_slice(rid);
    out.extend_from_slice(ext_key);
    out.extend_from_slice(phone_ident);
    out.extend_from_slice(pairing_id);
    out.extend_from_slice(session_rid);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn len_prefixed_carries_context_length() {
        assert_eq!(
            len_prefixed(PAIRING_CONTEXT)[0],
            PAIRING_CONTEXT.len() as u8
        );
        assert_eq!(&len_prefixed(PAIRING_CONTEXT)[1..], PAIRING_CONTEXT);
    }

    #[test]
    fn prologues_match_the_certified_layouts() {
        let rid = [1u8; 16];
        let secret = [2u8; 16];
        let pairing = pairing_prologue(SUITE_V1, &rid, &secret);
        assert_eq!(&pairing[..17], PROTOCOL_CONTEXT);
        assert_eq!(pairing[17], SUITE_V1);
        assert_eq!(&pairing[18..22], b"pair");
        assert_eq!(&pairing[22..38], &rid);
        assert_eq!(&pairing[38..54], &secret);
        assert_eq!(pairing.len(), 54);

        let pairing_id = [3u8; 16];
        let session_rid = [4u8; 16];
        let session = session_prologue(SUITE_V1, &pairing_id, &session_rid);
        assert_eq!(&session[..17], PROTOCOL_CONTEXT);
        assert_eq!(session[17], SUITE_V1);
        assert_eq!(session.len(), 18 + 32);
    }

    #[test]
    fn frame1_and_ack_inputs_have_exact_layouts() {
        let hash = [5u8; 32];
        let rid = [1u8; 16];
        let ext_key = [6u8; 32];
        let phone_ident = [7u8; 32];
        let f1 = frame1_sig_input(
            SUITE_V1,
            &hash,
            &rid,
            &ext_key,
            &phone_ident,
            1_700_000_000_000,
        );
        assert_eq!(f1[0], PAIRING_CONTEXT.len() as u8);
        assert_eq!(&f1[1..1 + PAIRING_CONTEXT.len()], PAIRING_CONTEXT);
        let h = 1 + PAIRING_CONTEXT.len();
        assert_eq!(f1[h], ROLE_PHONE);
        assert_eq!(f1[h + 1], PURPOSE_PHONE_FRAME1);
        assert_eq!(f1[h + 2], SUITE_V1);
        assert_eq!(&f1[h + 3..h + 35], &hash);
        assert_eq!(&f1[h + 35..h + 51], &rid);
        assert_eq!(&f1[h + 51..h + 83], &ext_key);
        assert_eq!(&f1[h + 83..h + 115], &phone_ident);
        assert_eq!(&f1[h + 115..h + 123], &1_700_000_000_000u64.to_be_bytes());
        assert_eq!(f1.len(), h + 123);

        let pairing_id = [3u8; 16];
        let session_rid = [4u8; 16];
        let ack = ack_sig_input(
            SUITE_V1,
            EXT_ALG_ED25519,
            &hash,
            &rid,
            &ext_key,
            &phone_ident,
            &pairing_id,
            &session_rid,
        );
        let h = 1 + PAIRING_CONTEXT.len();
        assert_eq!(ack[h], ROLE_EXTENSION);
        assert_eq!(ack[h + 1], PURPOSE_EXTENSION_ACK);
        assert_eq!(ack[h + 2], SUITE_V1);
        assert_eq!(ack[h + 3], EXT_ALG_ED25519);
        assert_eq!(ack.len(), h + 4 + 32 + 16 + 32 + 32 + 16 + 16);
    }

    #[test]
    fn session_frame1_input_has_exact_layout() {
        let hash = [5u8; 32];
        for role in [ROLE_EXTENSION, ROLE_PHONE] {
            let input = session_frame1_sig_input(SUITE_V1, &hash, role);
            assert_eq!(input[0], DEVICE_AUTH_CONTEXT.len() as u8);
            assert_eq!(
                &input[1..1 + DEVICE_AUTH_CONTEXT.len()],
                DEVICE_AUTH_CONTEXT
            );
            let h = 1 + DEVICE_AUTH_CONTEXT.len();
            assert_eq!(input[h], role);
            assert_eq!(input[h + 1], SUITE_V1);
            assert_eq!(&input[h + 2..h + 34], &hash);
            assert_eq!(input.len(), h + 34);
        }
    }
}
