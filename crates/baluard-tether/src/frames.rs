//! The three signed pairing frames that ride the Noise transport after
//! the handshake splits (pairing note steps 7 and 9). Every frame is
//! exact-length on the wire; the extension counts exact-length
//! violations against its budget.

use crate::keys::PairingError;
use crate::params::{EXT_ALG_ED25519, ack_sig_input, approval_sig_input, frame1_sig_input};

/// Signature-algorithm byte carried by every frame. Version 1 speaks
/// Ed25519 only; any other byte is a length/shape violation.
pub const FRAME_ALG_V1: u8 = EXT_ALG_ED25519;

/// `alg || phone_ident || timestamp || signature`.
pub const FRAME1_LEN: usize = 1 + 32 + 8 + 64;
/// `alg || phone_ident || pairing_id || session_rid || signature`.
pub const APPROVAL_LEN: usize = 1 + 32 + 16 + 16 + 64;
/// `alg || signature` (every signed field is already pinned by the
/// handshake hash inside the signature input).
pub const ACK_LEN: usize = 1 + 64;

/// Phone transport frame 1 (pairing note step 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame1 {
    pub phone_ident: [u8; 32],
    pub timestamp_ms: u64,
    pub signature: [u8; 64],
}

impl Frame1 {
    pub fn encode(&self) -> [u8; FRAME1_LEN] {
        let mut out = [0u8; FRAME1_LEN];
        out[0] = FRAME_ALG_V1;
        out[1..33].copy_from_slice(&self.phone_ident);
        out[33..41].copy_from_slice(&self.timestamp_ms.to_be_bytes());
        out[41..105].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, PairingError> {
        let wire = exact(wire, FRAME1_LEN)?;
        Ok(Self {
            phone_ident: wire[1..33].try_into().expect("32-byte ident"),
            timestamp_ms: u64::from_be_bytes(wire[33..41].try_into().expect("8-byte ts")),
            signature: wire[41..105].try_into().expect("64-byte sig"),
        })
    }
}

/// Phone approval frame (pairing note step 9): carries the phone-minted
/// `pairing_id` and `session_rid` so the NK session prologue parameters
/// arrive authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFrame {
    pub phone_ident: [u8; 32],
    pub pairing_id: [u8; 16],
    pub session_rid: [u8; 16],
    pub signature: [u8; 64],
}

impl ApprovalFrame {
    pub fn encode(&self) -> [u8; APPROVAL_LEN] {
        let mut out = [0u8; APPROVAL_LEN];
        out[0] = FRAME_ALG_V1;
        out[1..33].copy_from_slice(&self.phone_ident);
        out[33..49].copy_from_slice(&self.pairing_id);
        out[49..65].copy_from_slice(&self.session_rid);
        out[65..129].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, PairingError> {
        let wire = exact(wire, APPROVAL_LEN)?;
        Ok(Self {
            phone_ident: wire[1..33].try_into().expect("32-byte ident"),
            pairing_id: wire[33..49].try_into().expect("16-byte pairing id"),
            session_rid: wire[49..65].try_into().expect("16-byte session rid"),
            signature: wire[65..129].try_into().expect("64-byte sig"),
        })
    }
}

/// Extension ack frame (pairing note step 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    pub signature: [u8; 64],
}

impl AckFrame {
    pub fn encode(&self) -> [u8; ACK_LEN] {
        let mut out = [0u8; ACK_LEN];
        out[0] = FRAME_ALG_V1;
        out[1..65].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, PairingError> {
        let wire = exact(wire, ACK_LEN)?;
        Ok(Self {
            signature: wire[1..65].try_into().expect("64-byte sig"),
        })
    }
}

/// Exact-length decode gate: wrong length or unknown algorithm byte is
/// a budget-counting violation, never a truncation.
fn exact(wire: &[u8], len: usize) -> Result<&[u8], PairingError> {
    if wire.len() != len || wire[0] != FRAME_ALG_V1 {
        return Err(PairingError::LengthViolation);
    }
    Ok(wire)
}

/// Builds the frame-1 signature input and signs it (phone side).
pub fn seal_frame1(
    signer: &crate::keys::TetherIdentityKey,
    suite: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    timestamp_ms: u64,
) -> Frame1 {
    let phone_ident = signer.public_bytes();
    let input = frame1_sig_input(
        suite,
        handshake_hash,
        rid,
        ext_key,
        &phone_ident,
        timestamp_ms,
    );
    Frame1 {
        phone_ident,
        timestamp_ms,
        signature: signer.sign(&input),
    }
}

/// Verifies frame 1 against the signature input (extension side).
pub fn open_frame1(
    frame: &Frame1,
    suite: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
) -> Result<(), PairingError> {
    let input = frame1_sig_input(
        suite,
        handshake_hash,
        rid,
        ext_key,
        &frame.phone_ident,
        frame.timestamp_ms,
    );
    crate::keys::TetherIdentityKey::verify(&frame.phone_ident, &input, &frame.signature)
}

/// Builds and signs the phone approval frame.
#[allow(clippy::too_many_arguments)]
pub fn seal_approval(
    signer: &crate::keys::TetherIdentityKey,
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    pairing_id: &[u8; 16],
    session_rid: &[u8; 16],
) -> ApprovalFrame {
    let phone_ident = signer.public_bytes();
    let input = approval_sig_input(
        suite,
        ext_alg,
        handshake_hash,
        rid,
        ext_key,
        &phone_ident,
        pairing_id,
        session_rid,
    );
    ApprovalFrame {
        phone_ident,
        pairing_id: *pairing_id,
        session_rid: *session_rid,
        signature: signer.sign(&input),
    }
}

/// Verifies the approval frame against the signature input.
#[allow(clippy::too_many_arguments)]
pub fn open_approval(
    frame: &ApprovalFrame,
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
) -> Result<(), PairingError> {
    let input = approval_sig_input(
        suite,
        ext_alg,
        handshake_hash,
        rid,
        ext_key,
        &frame.phone_ident,
        &frame.pairing_id,
        &frame.session_rid,
    );
    crate::keys::TetherIdentityKey::verify(&frame.phone_ident, &input, &frame.signature)
}

/// Builds and signs the extension ack frame.
#[allow(clippy::too_many_arguments)]
pub fn seal_ack(
    signer: &crate::keys::TetherIdentityKey,
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    phone_ident: &[u8; 32],
    pairing_id: &[u8; 16],
    session_rid: &[u8; 16],
) -> AckFrame {
    let input = ack_sig_input(
        suite,
        ext_alg,
        handshake_hash,
        rid,
        ext_key,
        phone_ident,
        pairing_id,
        session_rid,
    );
    AckFrame {
        signature: signer.sign(&input),
    }
}

/// Verifies the ack frame against the signature input.
#[allow(clippy::too_many_arguments)]
pub fn open_ack(
    frame: &AckFrame,
    suite: u8,
    ext_alg: u8,
    handshake_hash: &[u8; 32],
    rid: &[u8; 16],
    ext_key: &[u8],
    phone_ident: &[u8; 32],
    pairing_id: &[u8; 16],
    session_rid: &[u8; 16],
) -> Result<(), PairingError> {
    let input = ack_sig_input(
        suite,
        ext_alg,
        handshake_hash,
        rid,
        ext_key,
        phone_ident,
        pairing_id,
        session_rid,
    );
    let public: [u8; crate::params::ED25519_KEY_LEN] =
        ext_key.try_into().map_err(|_| PairingError::Signature)?;
    crate::keys::TetherIdentityKey::verify(&public, &input, &frame.signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::TetherIdentityKey;

    const HASH: [u8; 32] = [5u8; 32];
    const RID: [u8; 16] = [1u8; 16];
    const EXT_KEY: [u8; 32] = [6u8; 32];
    const PAIRING: [u8; 16] = [3u8; 16];
    const SESSION: [u8; 16] = [4u8; 16];

    #[test]
    fn frame1_encode_decode_round_trip() {
        let signer = TetherIdentityKey::from_seed([9u8; 32]);
        let frame = seal_frame1(
            &signer,
            crate::params::SUITE_V1,
            &HASH,
            &RID,
            &EXT_KEY,
            1_700_000_000_000,
        );
        let wire = frame.encode();
        assert_eq!(wire.len(), FRAME1_LEN);
        let decoded = Frame1::decode(&wire).unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn wrong_lengths_are_violations_never_truncations() {
        let signer = TetherIdentityKey::from_seed([9u8; 32]);
        let frame = seal_frame1(&signer, crate::params::SUITE_V1, &HASH, &RID, &EXT_KEY, 1);
        let mut wire = frame.encode().to_vec();
        wire.push(0);
        assert_eq!(Frame1::decode(&wire), Err(PairingError::LengthViolation));
        wire.pop();
        wire.pop();
        assert_eq!(Frame1::decode(&wire), Err(PairingError::LengthViolation));
        wire[0] = 0x02;
        assert_eq!(Frame1::decode(&wire), Err(PairingError::LengthViolation));
    }

    #[test]
    fn approval_and_ack_round_trip_and_verify() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let approval = seal_approval(
            &phone,
            crate::params::SUITE_V1,
            crate::params::EXT_ALG_ED25519,
            &HASH,
            &RID,
            &ext.public_bytes(),
            &PAIRING,
            &SESSION,
        );
        let decoded = ApprovalFrame::decode(&approval.encode()).unwrap();
        assert_eq!(decoded, approval);
        open_approval(
            &decoded,
            crate::params::SUITE_V1,
            crate::params::EXT_ALG_ED25519,
            &HASH,
            &RID,
            &ext.public_bytes(),
        )
        .unwrap();

        let ack = seal_ack(
            &ext,
            crate::params::SUITE_V1,
            crate::params::EXT_ALG_ED25519,
            &HASH,
            &RID,
            &ext.public_bytes(),
            &approval.phone_ident,
            &PAIRING,
            &SESSION,
        );
        let decoded_ack = AckFrame::decode(&ack.encode()).unwrap();
        open_ack(
            &decoded_ack,
            crate::params::SUITE_V1,
            crate::params::EXT_ALG_ED25519,
            &HASH,
            &RID,
            &ext.public_bytes(),
            &approval.phone_ident,
            &PAIRING,
            &SESSION,
        )
        .unwrap();
    }

    #[test]
    fn tampered_frames_fail_verification() {
        let phone = TetherIdentityKey::from_seed([9u8; 32]);
        let ext = TetherIdentityKey::from_seed([8u8; 32]);
        let mut frame = seal_frame1(
            &phone,
            crate::params::SUITE_V1,
            &HASH,
            &RID,
            &ext.public_bytes(),
            1,
        );
        frame.signature[0] ^= 0x01;
        assert_eq!(
            open_frame1(
                &frame,
                crate::params::SUITE_V1,
                &HASH,
                &RID,
                &ext.public_bytes()
            ),
            Err(PairingError::Signature)
        );
    }
}
