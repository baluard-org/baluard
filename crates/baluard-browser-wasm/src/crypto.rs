use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use bip39::Mnemonic;
use hkdf::Hkdf;
use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
use hpke::{Deserializable, OpModeR, Serializable, aead::AesGcm256, kdf::HkdfSha256};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x25519_dalek::StaticSecret;
use zeroize::{Zeroize, Zeroizing};

const BALUARD_VERSION: u8 = 4;
const ALG_AES_256_GCM: u16 = 0x0001;
const HEADER_SIZE: usize = 20;
const NONCE_SIZE: usize = 12;
const TAG_SIZE: usize = 16;
const GCM_TAG_LEN: usize = 16;
const HYBRID_PRIVATE_KEY_LEN: usize = 32;
const HYBRID_ENCAPPED_LEN: usize = 1120;
const HPKE_WRAP_FORMAT_VERSION: u8 = 1;
const KIT_CONTEXT: &str = "space-recovery-kit";
const LEGACY_RECOVERY_CONTEXT: &str = "recovery-keywrap";
const RK_CANARY_INFO: &[u8] = b"baluard-rk-canary-v1";
const RK_CANARY_PT: &[u8] = b"baluard-rk-ok";
const RK_CANARY_AAD: &[u8] = b"baluard-rk-canary-v1";
const KEK_CANARY_PT: &[u8] = b"baluard-kek-ok";
const KEK_CANARY_AAD: &[u8] = b"baluard-kek-canary-v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpkeSuite {
    ClassicX25519,
    HybridX25519MlKem768,
}

impl HpkeSuite {
    fn id(self) -> u16 {
        match self {
            HpkeSuite::ClassicX25519 => 0x0001,
            HpkeSuite::HybridX25519MlKem768 => 0x0002,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EnvelopeHeader {
    pub version: u8,
    pub alg_id: u16,
    pub key_epoch: u64,
    pub update_seq: u64,
    pub tier: Option<u8>,
}

pub struct ParsedEnvelope {
    pub header: EnvelopeHeader,
    pub nonce: [u8; 12],
    pub aad: Vec<u8>,
    pub tag: [u8; 16],
    pub ciphertext: Vec<u8>,
}

fn tier_code(tier: Option<u8>) -> &'static str {
    match tier {
        Some(1) => "xs",
        Some(2) => "s",
        Some(3) => "m",
        Some(4) => "l",
        Some(5) => "xl",
        _ => "none",
    }
}

pub fn deserialize_envelope(bytes: &[u8]) -> Result<ParsedEnvelope, String> {
    if bytes.len() < HEADER_SIZE + NONCE_SIZE + 2 + TAG_SIZE {
        return Err("envelope too short".into());
    }
    let version = bytes[0];
    if !matches!(version, 1 | 2 | 3 | BALUARD_VERSION) {
        return Err(format!("unsupported envelope version: {version}"));
    }
    let alg_id = u16::from_le_bytes([bytes[1], bytes[2]]);
    if alg_id != ALG_AES_256_GCM {
        return Err(format!("unsupported alg_id: {alg_id}"));
    }
    let key_epoch = u64::from_le_bytes(bytes[3..11].try_into().unwrap());
    let update_seq = u64::from_le_bytes(bytes[11..19].try_into().unwrap());
    let tier = match bytes[19] {
        0 => None,
        t @ 1..=5 => Some(t),
        other => return Err(format!("invalid tier byte: {other}")),
    };
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes[20..32]);
    let aad_len = u16::from_le_bytes([bytes[32], bytes[33]]) as usize;
    let aad_end = 34 + aad_len;
    if bytes.len() < aad_end + TAG_SIZE {
        return Err("envelope truncated before tag".into());
    }
    let aad = bytes[34..aad_end].to_vec();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&bytes[aad_end..aad_end + TAG_SIZE]);
    let ciphertext = bytes[aad_end + TAG_SIZE..].to_vec();
    Ok(ParsedEnvelope {
        header: EnvelopeHeader {
            version,
            alg_id,
            key_epoch,
            update_seq,
            tier,
        },
        nonce,
        aad,
        tag,
        ciphertext,
    })
}

#[allow(clippy::too_many_arguments)] // parameter list mirrors the request JSON fields / core AAD wire order
pub fn build_aad_for_version(
    version: u8,
    vault_id: Uuid,
    object_type: &str,
    object_id: Uuid,
    tier: Option<u8>,
    alg_id: u16,
    key_epoch: u64,
    update_seq: u64,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"baluard-aad-v3");
    hasher.update((1u64).to_le_bytes());
    hasher.update([version]);
    let vault_bytes = vault_id.as_bytes();
    hasher.update((vault_bytes.len() as u64).to_le_bytes());
    hasher.update(vault_bytes);
    let ot_bytes = object_type.as_bytes();
    hasher.update((ot_bytes.len() as u64).to_le_bytes());
    hasher.update(ot_bytes);
    let oid_bytes = object_id.as_bytes();
    hasher.update((oid_bytes.len() as u64).to_le_bytes());
    hasher.update(oid_bytes);
    let tier_bytes = tier_code(tier).as_bytes();
    hasher.update((tier_bytes.len() as u64).to_le_bytes());
    hasher.update(tier_bytes);
    hasher.update((2u64).to_le_bytes());
    hasher.update(alg_id.to_le_bytes());
    hasher.update((8u64).to_le_bytes());
    hasher.update(key_epoch.to_le_bytes());
    hasher.update((8u64).to_le_bytes());
    hasher.update(update_seq.to_le_bytes());
    hasher.finalize().to_vec()
}

pub fn decrypt_aead(key: &[u8; 32], env: &ParsedEnvelope) -> Result<Zeroizing<Vec<u8>>, String> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| format!("cipher init: {e}"))?;
    let nonce = Nonce::from(env.nonce);
    let mut combined = Zeroizing::new(Vec::with_capacity(env.ciphertext.len() + TAG_SIZE));
    combined.extend_from_slice(&env.ciphertext);
    combined.extend_from_slice(&env.tag);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &combined,
                aad: &env.aad,
            },
        )
        .map_err(|_| "AEAD decryption failed".to_string())?;
    Ok(Zeroizing::new(pt))
}

pub fn unpad(padded: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    if padded.len() < 4 {
        return Err("padded data too short".into());
    }
    let len = u32::from_le_bytes(padded[..4].try_into().unwrap()) as usize;
    if len > padded.len() - 4 {
        return Err("declared length exceeds padded buffer".into());
    }
    Ok(Zeroizing::new(padded[4..4 + len].to_vec()))
}

pub fn derive_sgk(root_key: &[u8; 64], epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(22);
    info.extend_from_slice(b"baluard-sgk-v1");
    info.extend_from_slice(&epoch.to_le_bytes());
    let hk = Hkdf::<Sha256>::new(None, root_key);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .expect("32 bytes is valid HKDF-SHA256 output");
    out
}

pub fn derive_item_key(sgk: &[u8; 32], cipher_id: Uuid, epoch: u64) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(39);
    info.extend_from_slice(b"baluard-item-v1");
    info.extend_from_slice(&epoch.to_le_bytes());
    info.extend_from_slice(cipher_id.as_bytes());
    let hk = Hkdf::<Sha256>::new(None, sgk);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *out)
        .expect("32 bytes is valid HKDF-SHA256 output");
    out
}

pub fn parse_suite(suite: Option<&serde_json::Value>) -> Result<Option<HpkeSuite>, String> {
    match suite {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => match s.as_str() {
            "ClassicX25519" => Ok(Some(HpkeSuite::ClassicX25519)),
            "HybridX25519MlKem768" => Ok(Some(HpkeSuite::HybridX25519MlKem768)),
            other => Err(format!("unsupported HPKE suite: {other}")),
        },
        Some(serde_json::Value::Number(n)) => match n.as_u64() {
            Some(1) => Ok(Some(HpkeSuite::ClassicX25519)),
            Some(2) => Ok(Some(HpkeSuite::HybridX25519MlKem768)),
            other => Err(format!("unsupported HPKE suite id: {other:?}")),
        },
        Some(_) => Err("invalid HPKE suite type".into()),
    }
}

fn build_hpke_info(
    suite: HpkeSuite,
    context: &str,
    hybrid_recipient_pub: Option<&[u8]>,
) -> Vec<u8> {
    let domain = b"baluard-hpke-wrap-v3";
    let ctx_bytes = context.as_bytes();
    let mut info = Vec::with_capacity(domain.len() + 1 + 2 + 8 + ctx_bytes.len() + 40);
    info.extend_from_slice(domain);
    info.push(HPKE_WRAP_FORMAT_VERSION);
    info.extend_from_slice(&suite.id().to_le_bytes());
    info.extend_from_slice(&(ctx_bytes.len() as u64).to_le_bytes());
    info.extend_from_slice(ctx_bytes);
    if let Some(pk) = hybrid_recipient_pub {
        let digest = Sha256::digest(pk);
        info.extend_from_slice(&(digest.len() as u64).to_le_bytes());
        info.extend_from_slice(&digest);
    }
    info
}

fn unwrap_hpke(
    suite: Option<HpkeSuite>,
    eph_pub: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
    classic_priv: &StaticSecret,
    hybrid_seed: Option<&[u8; 32]>,
    context: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut ct_with_tag = Zeroizing::new(Vec::with_capacity(ct.len() + GCM_TAG_LEN));
    ct_with_tag.extend_from_slice(ct);
    ct_with_tag.extend_from_slice(tag);
    let aad = format!("baluard-keywrap/{context}");

    match suite {
        None => {
            if eph_pub.len() != 32 {
                return Err("invalid classic ephemeral pubkey length".into());
            }
            let encapped = <X25519HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(eph_pub)
                .map_err(|e| format!("encapped import: {e}"))?;
            let priv_bytes = Zeroizing::new(classic_priv.to_bytes());
            let recip_priv =
                <X25519HkdfSha256 as hpke::kem::Kem>::PrivateKey::from_bytes(&*priv_bytes)
                    .map_err(|e| format!("privkey import: {e}"))?;
            let pt = hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &recip_priv,
                &encapped,
                b"baluard-hpke-wrap-v2",
                &ct_with_tag,
                aad.as_bytes(),
            )
            .map_err(|e| format!("HPKE open: {e}"))?;
            Ok(Zeroizing::new(pt))
        }
        Some(HpkeSuite::ClassicX25519) => {
            if eph_pub.len() != 32 {
                return Err("invalid classic ephemeral pubkey length".into());
            }
            let info = build_hpke_info(HpkeSuite::ClassicX25519, context, None);
            let encapped = <X25519HkdfSha256 as hpke::kem::Kem>::EncappedKey::from_bytes(eph_pub)
                .map_err(|e| format!("encapped import: {e}"))?;
            let priv_bytes = Zeroizing::new(classic_priv.to_bytes());
            let recip_priv =
                <X25519HkdfSha256 as hpke::kem::Kem>::PrivateKey::from_bytes(&*priv_bytes)
                    .map_err(|e| format!("privkey import: {e}"))?;
            let pt = hpke::single_shot_open::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
                &OpModeR::Base,
                &recip_priv,
                &encapped,
                &info,
                &ct_with_tag,
                aad.as_bytes(),
            )
            .map_err(|e| format!("HPKE open: {e}"))?;
            Ok(Zeroizing::new(pt))
        }
        Some(HpkeSuite::HybridX25519MlKem768) => {
            if eph_pub.len() != HYBRID_ENCAPPED_LEN {
                return Err("invalid hybrid ephemeral pubkey length".into());
            }
            let seed = hybrid_seed.ok_or("missing hybrid recovery key")?;
            let encapped =
                <XWingRejectNonContrib as hpke::kem::Kem>::EncappedKey::from_bytes(eph_pub)
                    .map_err(|e| format!("hybrid encapped import: {e}"))?;
            let recip_priv =
                <XWingRejectNonContrib as hpke::kem::Kem>::PrivateKey::from_bytes(seed)
                    .map_err(|e| format!("hybrid privkey import: {e}"))?;
            let recip_pub = <XWingRejectNonContrib as hpke::kem::Kem>::sk_to_pk(&recip_priv);
            let recip_pub_bytes = recip_pub.to_bytes();
            let info = build_hpke_info(
                HpkeSuite::HybridX25519MlKem768,
                context,
                Some(recip_pub_bytes.as_slice()),
            );
            let pt = hpke::single_shot_open::<AesGcm256, HkdfSha256, XWingRejectNonContrib>(
                &OpModeR::Base,
                &recip_priv,
                &encapped,
                &info,
                &ct_with_tag,
                aad.as_bytes(),
            )
            .map_err(|e| format!("hybrid HPKE open: {e}"))?;
            Ok(Zeroizing::new(pt))
        }
    }
}

pub fn phrase_to_keys(phrase: &str) -> Result<(StaticSecret, Zeroizing<[u8; 32]>), String> {
    let mnemonic =
        Mnemonic::parse_normalized(phrase).map_err(|e| format!("invalid recovery phrase: {e}"))?;
    let mut raw_entropy = mnemonic.to_entropy();
    if raw_entropy.len() != 32 {
        raw_entropy.zeroize();
        return Err("recovery phrase must be 24 words".into());
    }
    let mut stack_seed = mnemonic.to_seed("");
    let mut seed = Zeroizing::new([0u8; 64]);
    seed.copy_from_slice(&stack_seed);
    zeroize::Zeroize::zeroize(&mut stack_seed);
    drop(mnemonic);
    raw_entropy.zeroize();

    let mut classic_bytes = Zeroizing::new([0u8; 32]);
    classic_bytes.copy_from_slice(&seed[..32]);
    let classic = StaticSecret::from(*classic_bytes);

    let hk = Hkdf::<Sha256>::new(None, &*seed);
    let mut ikm = Zeroizing::new([0u8; 32]);
    hk.expand(b"baluard-recovery-hybrid-v1", &mut *ikm)
        .expect("32 bytes is valid HKDF output");
    let (hybrid_sk, _) = <XWingRejectNonContrib as hpke::kem::Kem>::derive_keypair(&*ikm);
    let mut hybrid_seed = Zeroizing::new([0u8; HYBRID_PRIVATE_KEY_LEN]);
    hybrid_sk.write_exact(&mut *hybrid_seed);

    Ok((classic, hybrid_seed))
}

#[derive(Deserialize)]
struct RecoveryKitFile {
    format: u8,
    vault_id: String,
    recipient_pub: String,
    #[serde(default)]
    hybrid_recipient_pub: Option<String>,
    ephemeral_pub: String,
    encrypted_key: String,
    tag: String,
    #[serde(default)]
    suite: Option<serde_json::Value>,
    #[serde(default)]
    verifier_pub: Option<String>,
    created_at: u64,
    root_check: String,
}

#[derive(Deserialize)]
struct LegacyRecoveryFile {
    ephemeral_public: String,
    encrypted_key: String,
    tag: String,
    #[serde(default)]
    suite: Option<serde_json::Value>,
}

pub fn unwrap_root_from_kit(
    kit_json: &str,
    vault_id: Uuid,
    phrase: &str,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let kit: RecoveryKitFile =
        serde_json::from_str(kit_json).map_err(|e| format!("recovery kit json: {e}"))?;
    if kit.format != 2 {
        return Err(format!("unsupported recovery kit format: {}", kit.format));
    }
    if kit.vault_id != vault_id.to_string() {
        return Err("recovery kit belongs to a different vault".into());
    }
    let suite = parse_suite(kit.suite.as_ref())?;
    let (classic, hybrid_seed) = phrase_to_keys(phrase)?;
    let eph = hex::decode(&kit.ephemeral_pub).map_err(|e| format!("kit ephemeral hex: {e}"))?;
    let ct = hex::decode(&kit.encrypted_key).map_err(|e| format!("kit ct hex: {e}"))?;
    let tag_vec = hex::decode(&kit.tag).map_err(|e| format!("kit tag hex: {e}"))?;
    let tag: [u8; 16] = tag_vec
        .try_into()
        .map_err(|_| "invalid recovery kit tag length".to_string())?;

    let raw = unwrap_hpke(
        suite,
        &eph,
        &ct,
        &tag,
        &classic,
        Some(&hybrid_seed),
        KIT_CONTEXT,
    )?;
    let root: [u8; 64] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "unwrapped root key length mismatch".to_string())?;
    let root_key = Zeroizing::new(root);

    verify_root_check(&root_key, &kit)?;
    Ok(root_key)
}

fn verify_root_check(root_key: &[u8; 64], kit: &RecoveryKitFile) -> Result<(), String> {
    let hk = Hkdf::<Sha256>::new(None, root_key);
    let mut check_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"baluard-kit-root-check-v1", &mut *check_key)
        .expect("32 bytes is valid HKDF output");

    let parts: Vec<&str> = kit.root_check.split(':').collect();
    if parts.len() != 3 {
        return Err("recovery kit root_check malformed".into());
    }
    let nonce_vec = hex::decode(parts[0]).map_err(|e| format!("root_check nonce: {e}"))?;
    let ct_vec = hex::decode(parts[1]).map_err(|e| format!("root_check ct: {e}"))?;
    let tag_vec = hex::decode(parts[2]).map_err(|e| format!("root_check tag: {e}"))?;
    let nonce: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "root_check nonce length".to_string())?;
    let tag: [u8; 16] = tag_vec
        .try_into()
        .map_err(|_| "root_check tag length".to_string())?;

    let env = ParsedEnvelope {
        header: EnvelopeHeader {
            version: BALUARD_VERSION,
            alg_id: ALG_AES_256_GCM,
            key_epoch: 0,
            update_seq: 0,
            tier: None,
        },
        nonce,
        aad: KIT_CONTEXT.as_bytes().to_vec(),
        tag,
        ciphertext: ct_vec,
    };
    let pt = decrypt_aead(&check_key, &env)?;
    let expected = match kit.hybrid_recipient_pub.as_deref() {
        Some(h) => format!(
            "{}|{}|{}|{}|{}",
            kit.vault_id,
            kit.recipient_pub,
            kit.verifier_pub.as_deref().unwrap_or(""),
            kit.created_at,
            h
        ),
        None => format!(
            "{}|{}|{}|{}",
            kit.vault_id,
            kit.recipient_pub,
            kit.verifier_pub.as_deref().unwrap_or(""),
            kit.created_at
        ),
    };
    if pt.as_slice() != expected.as_bytes() {
        return Err("recovery kit root_check mismatch".into());
    }
    Ok(())
}

pub fn unwrap_root_from_legacy_recovery(
    recovery_json: &str,
    phrase: &str,
) -> Result<Zeroizing<[u8; 64]>, String> {
    let rec: LegacyRecoveryFile =
        serde_json::from_str(recovery_json).map_err(|e| format!("recovery json: {e}"))?;
    let suite = parse_suite(rec.suite.as_ref())?;
    let (classic, hybrid_seed) = phrase_to_keys(phrase)?;
    let eph = hex::decode(&rec.ephemeral_public).map_err(|e| format!("recovery eph hex: {e}"))?;
    let ct = hex::decode(&rec.encrypted_key).map_err(|e| format!("recovery ct hex: {e}"))?;
    let tag_vec = hex::decode(&rec.tag).map_err(|e| format!("recovery tag hex: {e}"))?;
    let tag: [u8; 16] = tag_vec
        .try_into()
        .map_err(|_| "invalid recovery tag length".to_string())?;
    let raw = unwrap_hpke(
        suite,
        &eph,
        &ct,
        &tag,
        &classic,
        Some(&hybrid_seed),
        LEGACY_RECOVERY_CONTEXT,
    )?;
    let root: [u8; 64] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "unwrapped root key length mismatch".to_string())?;
    Ok(Zeroizing::new(root))
}

pub fn verify_rk_canary(root_key: &[u8; 64], canary_bytes: &[u8]) -> Result<(), String> {
    let hk = Hkdf::<Sha256>::new(None, root_key);
    let mut canary_key = Zeroizing::new([0u8; 32]);
    hk.expand(RK_CANARY_INFO, &mut *canary_key)
        .expect("32 bytes is valid HKDF output");
    let env = deserialize_envelope(canary_bytes)?;
    if env.aad != RK_CANARY_AAD {
        return Err("rk canary AAD mismatch".into());
    }
    let pt = decrypt_aead(&canary_key, &env)?;
    if pt.as_slice() != RK_CANARY_PT {
        return Err("root key canary mismatch".into());
    }
    Ok(())
}

#[derive(Deserialize)]
struct KdfParamsJson {
    kdf: String,
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
    salt: String,
}

const KDF_MIN_MEMORY_KIB: u32 = 19 * 1024;
const KDF_MAX_MEMORY_KIB: u32 = 256 * 1024;
const KDF_MAX_TIME_COST: u32 = 10;
const KDF_MAX_PARALLELISM: u32 = 8;

fn parse_validated_kdf_params(kdf_params_json: &str) -> Result<KdfParamsJson, String> {
    let params: KdfParamsJson =
        serde_json::from_str(kdf_params_json).map_err(|e| format!("kdf params json: {e}"))?;
    if params.kdf != "argon2id" {
        return Err(format!("unsupported KDF: {}", params.kdf));
    }
    if params.memory_kib < KDF_MIN_MEMORY_KIB || params.memory_kib > KDF_MAX_MEMORY_KIB {
        return Err(format!(
            "argon2 memory_kib {} outside {KDF_MIN_MEMORY_KIB}..={KDF_MAX_MEMORY_KIB}",
            params.memory_kib
        ));
    }
    if params.time_cost < 1 || params.time_cost > KDF_MAX_TIME_COST {
        return Err(format!(
            "argon2 time_cost {} outside 1..={KDF_MAX_TIME_COST}",
            params.time_cost
        ));
    }
    if params.parallelism < 1 || params.parallelism > KDF_MAX_PARALLELISM {
        return Err(format!(
            "argon2 parallelism {} outside 1..={KDF_MAX_PARALLELISM}",
            params.parallelism
        ));
    }
    Ok(params)
}

fn derive_kek_with_salt(
    password: &str,
    params: &KdfParamsJson,
    salt: &[u8],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let argon_params = Params::new(
        params.memory_kib,
        params.time_cost,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| format!("argon2 params: {e}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *kek)
        .map_err(|e| format!("argon2id: {e}"))?;
    Ok(kek)
}

pub fn derive_kek(password: &str, kdf_params_json: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = parse_validated_kdf_params(kdf_params_json)?;
    let salt = hex::decode(&params.salt).map_err(|e| format!("kdf salt hex: {e}"))?;
    if salt.len() != 32 {
        return Err("invalid kdf salt length".into());
    }
    derive_kek_with_salt(password, &params, &salt)
}

pub fn verify_kek_canary_with_kek(kek: &[u8; 32], canary_bytes: &[u8]) -> Result<(), String> {
    let hk = Hkdf::<Sha256>::new(None, kek);
    let mut session_key = Zeroizing::new([0u8; 32]);
    hk.expand(b"baluard-session-v1", &mut *session_key)
        .expect("32 bytes is valid HKDF output");

    let env = deserialize_envelope(canary_bytes)?;
    if env.aad != KEK_CANARY_AAD {
        return Err("kek canary AAD mismatch".into());
    }
    let pt = decrypt_aead(&session_key, &env)?;
    if pt.as_slice() != KEK_CANARY_PT {
        return Err("master password verification failed".into());
    }
    Ok(())
}

pub fn verify_kek_canary(
    password: &str,
    kdf_params_json: &str,
    canary_bytes: &[u8],
) -> Result<(), String> {
    let kek = derive_kek(password, kdf_params_json)?;
    verify_kek_canary_with_kek(&kek, canary_bytes)
}

#[derive(Serialize, Deserialize)]
struct LocalWrapPayload {
    root_key_b64: String,
    provider_token: String,
    #[serde(default)]
    refresh_token: String,
}

impl Drop for LocalWrapPayload {
    fn drop(&mut self) {
        self.root_key_b64.zeroize();
        self.provider_token.zeroize();
        self.refresh_token.zeroize();
    }
}

fn derive_local_wrap_key(
    password: &str,
    kdf_params_json: &str,
    local_salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = parse_validated_kdf_params(kdf_params_json)?;
    let local_kek = derive_kek_with_salt(password, &params, local_salt)?;
    let hk = Hkdf::<Sha256>::new(None, &*local_kek);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(b"baluard-browser-local-wrap-v2", &mut *key)
        .expect("32 bytes is valid HKDF output");
    Ok(key)
}

fn push_len_prefixed(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn local_wrap_aad(
    provider: &str,
    repo: &str,
    base_url: &str,
    branch: &str,
    vault_id: &str,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(
        64 + provider.len() + repo.len() + base_url.len() + branch.len() + vault_id.len(),
    );
    aad.extend_from_slice(b"baluard-browser-wrap-v2");
    push_len_prefixed(&mut aad, provider);
    push_len_prefixed(&mut aad, repo);
    push_len_prefixed(&mut aad, base_url);
    push_len_prefixed(&mut aad, branch);
    push_len_prefixed(&mut aad, vault_id);
    aad
}

pub fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[cfg(target_arch = "wasm32")]
    {
        #[link(wasm_import_module = "env")]
        unsafe extern "C" {
            fn bw_random_fill(ptr: *mut u8, len: usize) -> i32;
        }
        let rc = unsafe { bw_random_fill(buf.as_mut_ptr(), buf.len()) };
        if rc != 0 {
            return Err("rng fill failed".to_string());
        }
        Ok(())
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        getrandom::fill(buf).map_err(|e| format!("rng: {e}"))
    }
}

#[allow(clippy::too_many_arguments)] // parameter list mirrors the request JSON fields / core AAD wire order
pub fn seal_local_vault(
    root_key: &[u8; 64],
    provider_token: &str,
    refresh_token: &str,
    provider: &str,
    repo: &str,
    base_url: &str,
    branch: &str,
    vault_id: &str,
    password: &str,
    kdf_params_json: &str,
) -> Result<(String, String, String), String> {
    let mut local_salt = [0u8; 32];
    fill_random(&mut local_salt)?;
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    fill_random(&mut nonce_bytes)?;

    let wrap_key = derive_local_wrap_key(password, kdf_params_json, &local_salt)?;
    let payload = LocalWrapPayload {
        root_key_b64: base64::engine::general_purpose::STANDARD.encode(root_key),
        provider_token: provider_token.to_string(),
        refresh_token: refresh_token.to_string(),
    };
    let pt = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);
    let cipher = Aes256Gcm::new_from_slice(&*wrap_key).map_err(|e| format!("cipher init: {e}"))?;
    let aad = local_wrap_aad(provider, repo, base_url, branch, vault_id);
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: pt.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| "local vault seal failed".to_string())?;
    Ok((
        base64::engine::general_purpose::STANDARD.encode(local_salt),
        base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
        base64::engine::general_purpose::STANDARD.encode(ct),
    ))
}

/// Root key plus the provider token pair recovered from the sealed local vault.
type LocalVaultUnseal = (Zeroizing<[u8; 64]>, Zeroizing<String>, Zeroizing<String>);

#[allow(clippy::too_many_arguments)] // parameter list mirrors the request JSON fields / core AAD wire order
pub fn open_local_vault(
    password: &str,
    kdf_params_json: &str,
    local_salt_b64: &str,
    provider: &str,
    repo: &str,
    base_url: &str,
    branch: &str,
    vault_id: &str,
    nonce_b64: &str,
    ct_b64: &str,
) -> Result<LocalVaultUnseal, String> {
    const FAIL_MSG: &str = "Wrong master password or corrupted local vault.";
    let salt_vec = base64::engine::general_purpose::STANDARD
        .decode(local_salt_b64)
        .map_err(|_| FAIL_MSG.to_string())?;
    let local_salt: [u8; 32] = salt_vec.try_into().map_err(|_| FAIL_MSG.to_string())?;
    let nonce_vec = base64::engine::general_purpose::STANDARD
        .decode(nonce_b64)
        .map_err(|_| FAIL_MSG.to_string())?;
    let nonce_arr: [u8; NONCE_SIZE] = nonce_vec.try_into().map_err(|_| FAIL_MSG.to_string())?;
    let ct = base64::engine::general_purpose::STANDARD
        .decode(ct_b64)
        .map_err(|_| FAIL_MSG.to_string())?;
    let wrap_key = derive_local_wrap_key(password, kdf_params_json, &local_salt)?;
    let cipher = Aes256Gcm::new_from_slice(&*wrap_key).map_err(|_| FAIL_MSG.to_string())?;
    let aad = local_wrap_aad(provider, repo, base_url, branch, vault_id);
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &Nonce::from(nonce_arr),
                Payload {
                    msg: &ct,
                    aad: &aad,
                },
            )
            .map_err(|_| FAIL_MSG.to_string())?,
    );
    let payload: LocalWrapPayload =
        serde_json::from_slice(&pt).map_err(|_| FAIL_MSG.to_string())?;
    let root_vec = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(&payload.root_key_b64)
            .map_err(|_| FAIL_MSG.to_string())?,
    );
    let root_arr: [u8; 64] = root_vec
        .as_slice()
        .try_into()
        .map_err(|_| FAIL_MSG.to_string())?;
    Ok((
        Zeroizing::new(root_arr),
        Zeroizing::new(payload.provider_token.clone()),
        Zeroizing::new(payload.refresh_token.clone()),
    ))
}
