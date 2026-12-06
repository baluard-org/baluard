//! Ephemeral standalone access requests in WASM (ADR 0119).
//!
//! Generates an in-RAM hybrid X-Wing keypair and 8-character Crockford base32
//! code, builds the canonical `access.request` envelope for `refs/notes/baluard-msgs`,
//! and decapsulates + verifies `access.grant` using the user's master password KEK.

use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWingRejectNonContrib;
use hpke::{Deserializable, OpModeR, Serializable};
use serde::Serialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const CODE_LEN: usize = 8;
const NONCE_LEN: usize = 16;
const HYBRID_ENCAPPED_LEN: usize = 1120;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const GRANT_INFO_PREFIX: &[u8] = b"baluard-access-grant-v1";
const CODE_SALT_PREFIX: &[u8] = b"baluard-access-code-v1";
const CODE_KEK_INFO: &[u8] = b"baluard-access-code-kek-v1";
const REQ_TAG_PREFIX: &[u8] = b"baluard-access-req-v1";

static PENDING_ACCESS: Mutex<Option<PendingAccessState>> = Mutex::new(None);

struct PendingAccessState {
    vault_id: Uuid,
    epoch: u64,
    eph_seed: Zeroizing<[u8; 32]>,
    eph_pub_hash: [u8; 32],
    kek: Zeroizing<[u8; 32]>,
    req_id: String,
}

#[derive(Serialize)]
pub struct BeginAccessResp {
    pub req_id: String,
    pub path: String,
    pub envelope_json: String,
    pub code: String,
}

pub fn clear_pending_access() {
    if let Ok(mut guard) = PENDING_ACCESS.lock() {
        *guard = None;
    }
}

fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    crate::crypto::fill_random(buf)
}

fn generate_code() -> Result<Zeroizing<String>, String> {
    let mut bytes = [0u8; CODE_LEN];
    fill_random(&mut bytes)?;
    let mut out = String::with_capacity(CODE_LEN);
    for b in bytes {
        out.push(CROCKFORD[(b & 0x1f) as usize] as char);
    }
    Ok(Zeroizing::new(out))
}

/// Canonical JSON writer matching `baluard_core::sync::msgbus::canonical` (ADR 0107).
pub fn canonical_json(value: &serde_json::Value) -> Result<String, String> {
    let mut out = String::new();
    write_canonical(value, &mut out)?;
    Ok(out)
}

fn write_canonical(value: &serde_json::Value, out: &mut String) -> Result<(), String> {
    use serde_json::Value;
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i.abs() > ((1i64 << 53) - 1) {
                    return Err("integer outside safe 53-bit range".into());
                }
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                if u > ((1u64 << 53) - 1) {
                    return Err("integer outside safe 53-bit range".into());
                }
                out.push_str(&u.to_string());
            } else {
                return Err("floats are forbidden in msgbus envelopes".into());
            }
        }
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).map_err(|e| e.to_string())?);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (idx, k) in keys.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).map_err(|e| e.to_string())?);
                out.push(':');
                write_canonical(&map[*k], out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

pub fn compute_message_id(envelope: &serde_json::Value) -> Result<String, String> {
    let mut base = envelope
        .as_object()
        .ok_or("envelope must be an object")?
        .clone();
    base.remove("id");
    base.remove("sig");
    let canon = canonical_json(&serde_json::Value::Object(base))?;
    Ok(hex::encode(Sha256::digest(canon.as_bytes())))
}

fn compute_request_tag(
    kek: &[u8; 32],
    code: &str,
    vault_id: &str,
    epoch: u64,
    at: u64,
    eph_pub: &[u8],
    nonce: &[u8],
) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut kek_subkey = Zeroizing::new([0u8; 32]);
    hk.expand(CODE_KEK_INFO, kek_subkey.as_mut())
        .map_err(|e| format!("hkdf access code kek: {e}"))?;

    let mut hasher = Sha256::new();
    hasher.update(CODE_SALT_PREFIX);
    hasher.update(vault_id.as_bytes());
    hasher.update(nonce);
    let salt: [u8; 32] = hasher.finalize().into();

    let mut ikm = Zeroizing::new(Vec::with_capacity(code.len() + 32));
    ikm.extend_from_slice(code.as_bytes());
    ikm.extend_from_slice(kek_subkey.as_ref());

    let params = Params::new(19_456, 2, 1, Some(32)).map_err(|e| format!("argon2: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&ikm, &salt, key.as_mut())
        .map_err(|e| format!("argon2 code kdf: {e}"))?;

    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key.as_ref()).map_err(|e| e.to_string())?;
    mac.update(REQ_TAG_PREFIX);
    mac.update(vault_id.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&at.to_be_bytes());
    mac.update(eph_pub);
    mac.update(nonce);
    Ok(mac.finalize().into_bytes().into())
}

pub fn begin_access_request(
    vault_id_str: &str,
    epoch: u64,
    at: u64,
    kek: Zeroizing<[u8; 32]>,
) -> Result<BeginAccessResp, String> {
    let vault_id = Uuid::parse_str(vault_id_str).map_err(|e| format!("vault_id: {e}"))?;
    let canonical_vault_id = vault_id.to_string();
    let mut ikm = Zeroizing::new([0u8; 32]);
    fill_random(ikm.as_mut())?;
    let (sk, pk) = <XWingRejectNonContrib as hpke::kem::Kem>::derive_keypair(&*ikm);
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    sk.write_exact(&mut *eph_seed);
    let eph_pub = pk.to_bytes().to_vec();
    let eph_pub_hash: [u8; 32] = Sha256::digest(&eph_pub).into();

    let mut nonce = [0u8; NONCE_LEN];
    fill_random(&mut nonce)?;
    let code = generate_code()?;
    let tag = compute_request_tag(
        &kek,
        &code,
        &canonical_vault_id,
        epoch,
        at,
        &eph_pub,
        &nonce,
    )?;

    let base = serde_json::json!({
        "v": 1,
        "type": "access.request",
        "from": "standalone",
        "at": at,
        "body": {
            "epoch": epoch,
            "eph_pub": hex::encode(&eph_pub),
            "nonce": hex::encode(nonce),
            "tag": hex::encode(tag),
        }
    });
    let req_id = compute_message_id(&base)?;
    let mut full = base.as_object().expect("object").clone();
    full.insert("id".into(), serde_json::Value::String(req_id.clone()));
    let envelope_json = canonical_json(&serde_json::Value::Object(full))?;
    let path = format!("msgs/access/{at}-{req_id}.json");

    let mut guard = PENDING_ACCESS
        .lock()
        .map_err(|_| "pending access lock poisoned")?;
    *guard = Some(PendingAccessState {
        vault_id,
        epoch,
        eph_seed,
        eph_pub_hash,
        kek,
        req_id: req_id.clone(),
    });

    Ok(BeginAccessResp {
        req_id,
        path,
        envelope_json,
        code: (*code).clone(),
    })
}

pub fn open_pending_grant(
    vault_id: Uuid,
    epoch: u64,
    req_id: &str,
    enc_b64: &str,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let guard = PENDING_ACCESS
        .lock()
        .map_err(|_| "pending access lock poisoned")?;
    let current = guard
        .as_ref()
        .ok_or("no pending standalone access request")?;
    if current.vault_id != vault_id || current.epoch != epoch || current.req_id != req_id {
        return Err("grant does not match active standalone access request".into());
    }
    open_grant_with_state(current, enc_b64, &current.kek)
}

fn open_grant_with_state(
    state: &PendingAccessState,
    enc_b64: &str,
    kek: &[u8; 32],
) -> Result<Zeroizing<[u8; 64]>, String> {
    let vault_id = state.vault_id;
    let epoch = state.epoch;
    let req_id = state.req_id.as_str();

    let raw = URL_SAFE_NO_PAD
        .decode(enc_b64)
        .map_err(|e| format!("grant enc base64: {e}"))?;
    if raw.len() != HYBRID_ENCAPPED_LEN + 96 + 16 {
        return Err("grant enc payload has invalid length".into());
    }
    let (encapped_bytes, ct_with_tag) = raw.split_at(HYBRID_ENCAPPED_LEN);
    let encapped =
        <XWingRejectNonContrib as hpke::kem::Kem>::EncappedKey::from_bytes(encapped_bytes)
            .map_err(|e| format!("encapped import: {e}"))?;
    let sk = <XWingRejectNonContrib as hpke::kem::Kem>::PrivateKey::from_bytes(&*state.eph_seed)
        .map_err(|e| format!("hybrid seed import: {e}"))?;

    let vault_id_str = vault_id.to_string();
    let mut info = Vec::with_capacity(
        GRANT_INFO_PREFIX.len() + 4 + vault_id_str.len() + 8 + 4 + req_id.len() + 32,
    );
    info.extend_from_slice(GRANT_INFO_PREFIX);
    info.extend_from_slice(&(vault_id_str.len() as u32).to_be_bytes());
    info.extend_from_slice(vault_id_str.as_bytes());
    info.extend_from_slice(&epoch.to_be_bytes());
    info.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
    info.extend_from_slice(req_id.as_bytes());
    info.extend_from_slice(&state.eph_pub_hash);

    let mut aad =
        Vec::with_capacity(GRANT_INFO_PREFIX.len() + 4 + vault_id_str.len() + 8 + 4 + req_id.len());
    aad.extend_from_slice(GRANT_INFO_PREFIX);
    aad.extend_from_slice(&(vault_id_str.len() as u32).to_be_bytes());
    aad.extend_from_slice(vault_id_str.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(req_id.as_bytes());

    let plaintext = Zeroizing::new(
        hpke::single_shot_open::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
            &OpModeR::Base,
            &sk,
            &encapped,
            &info,
            ct_with_tag,
            &aad,
        )
        .map_err(|e| format!("grant hpke open: {e}"))?,
    );
    if plaintext.len() != 96 {
        return Err("grant plaintext length mismatch".into());
    }

    let mut root_key = Zeroizing::new([0u8; 64]);
    root_key.copy_from_slice(&plaintext[..64]);

    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut mac_key = Zeroizing::new([0u8; 32]);
    hk.expand(GRANT_INFO_PREFIX, mac_key.as_mut())
        .map_err(|e| format!("grant mac hkdf: {e}"))?;

    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(mac_key.as_ref()).map_err(|e| e.to_string())?;
    mac.update(&(vault_id_str.len() as u32).to_be_bytes());
    mac.update(vault_id_str.as_bytes());
    mac.update(&epoch.to_be_bytes());
    mac.update(&(req_id.len() as u32).to_be_bytes());
    mac.update(req_id.as_bytes());
    mac.update(&state.eph_pub_hash);
    mac.update(&*root_key);
    mac.verify_slice(&plaintext[64..])
        .map_err(|_| "grant master-password verification failed".to_string())?;

    Ok(root_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hpke::OpModeS;

    #[test]
    fn wasm_access_request_and_grant_roundtrip() {
        let vault_id = "11111111-1111-1111-1111-111111111111";
        let (sk, pk) = <XWingRejectNonContrib as hpke::kem::Kem>::gen_keypair();
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        sk.write_exact(&mut *eph_seed);
        let eph_pub = pk.to_bytes().to_vec();
        let eph_pub_hash: [u8; 32] = Sha256::digest(&eph_pub).into();
        let nonce = [0x11u8; NONCE_LEN];
        let code = "ABCDEF23";
        let at = 1_800_000_000u64;
        let root_key = [0xCCu8; 64];
        let kek = Zeroizing::new([0x44u8; 32]);
        let tag = compute_request_tag(&kek, code, vault_id, 2, at, &eph_pub, &nonce).unwrap();
        let base = serde_json::json!({
            "v": 1,
            "type": "access.request",
            "from": "standalone",
            "at": at,
            "body": {
                "epoch": 2,
                "eph_pub": hex::encode(&eph_pub),
                "nonce": hex::encode(nonce),
                "tag": hex::encode(tag),
            }
        });
        let req_id = compute_message_id(&base).unwrap();
        let state = PendingAccessState {
            vault_id: Uuid::parse_str(vault_id).unwrap(),
            epoch: 2,
            eph_seed,
            eph_pub_hash,
            kek: kek.clone(),
            req_id: req_id.clone(),
        };

        let hk = Hkdf::<Sha256>::new(None, &*kek);
        let mut mac_key = [0u8; 32];
        hk.expand(GRANT_INFO_PREFIX, &mut mac_key).unwrap();
        let mut mac = <HmacSha256 as KeyInit>::new_from_slice(&mac_key).unwrap();
        mac.update(&(vault_id.len() as u32).to_be_bytes());
        mac.update(vault_id.as_bytes());
        mac.update(&2u64.to_be_bytes());
        mac.update(&(req_id.len() as u32).to_be_bytes());
        mac.update(req_id.as_bytes());
        mac.update(&eph_pub_hash);
        mac.update(&root_key);
        let tag: [u8; 32] = mac.finalize().into_bytes().into();

        let mut pt = [0u8; 96];
        pt[..64].copy_from_slice(&root_key);
        pt[64..].copy_from_slice(&tag);

        let recip_pub =
            <XWingRejectNonContrib as hpke::kem::Kem>::PublicKey::from_bytes(&eph_pub).unwrap();
        let mut info = Vec::new();
        info.extend_from_slice(GRANT_INFO_PREFIX);
        info.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
        info.extend_from_slice(vault_id.as_bytes());
        info.extend_from_slice(&2u64.to_be_bytes());
        info.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
        info.extend_from_slice(req_id.as_bytes());
        info.extend_from_slice(&eph_pub_hash);
        let mut aad = Vec::new();
        aad.extend_from_slice(GRANT_INFO_PREFIX);
        aad.extend_from_slice(&(vault_id.len() as u32).to_be_bytes());
        aad.extend_from_slice(vault_id.as_bytes());
        aad.extend_from_slice(&2u64.to_be_bytes());
        aad.extend_from_slice(&(req_id.len() as u32).to_be_bytes());
        aad.extend_from_slice(req_id.as_bytes());

        let (encapped, ct_with_tag) = hpke::single_shot_seal::<
            AesGcm256,
            HkdfSha256,
            XWingRejectNonContrib,
        >(&OpModeS::Base, &recip_pub, &info, &pt, &aad)
        .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&encapped.to_bytes());
        blob.extend_from_slice(&ct_with_tag);
        let enc_b64 = URL_SAFE_NO_PAD.encode(blob);

        let opened = open_grant_with_state(&state, &enc_b64, &kek).unwrap();
        assert_eq!(&*opened, &root_key);
        // Wrong KEK must fail closed.
        let wrong_kek = [0x45u8; 32];
        assert!(open_grant_with_state(&state, &enc_b64, &wrong_kek).is_err());

        // Bogus grant must NOT consume PENDING_ACCESS.
        let v_uuid = Uuid::parse_str(vault_id).unwrap();
        {
            let mut guard = PENDING_ACCESS.lock().unwrap();
            *guard = Some(state);
        }
        assert!(open_pending_grant(v_uuid, 2, &req_id, "not-valid-base64").is_err());
        assert!(open_pending_grant(v_uuid, 2, &req_id, &enc_b64).is_ok());
        clear_pending_access();
    }
}
