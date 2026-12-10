pub mod access;
pub mod crypto;
pub mod tether;
pub mod totp;
pub mod uri_match;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

static SESSION: Mutex<Option<SessionState>> = Mutex::new(None);

struct SessionState {
    vault_id: Uuid,
    slug: String,
    root_key: Zeroizing<[u8; 64]>,
    ciphers: HashMap<Uuid, DecryptedCipher>,
}

impl Drop for SessionState {
    fn drop(&mut self) {
        self.ciphers.clear();
    }
}

#[derive(Clone, Deserialize)]
struct CipherUri {
    uri: String,
    #[serde(default = "default_strategy")]
    match_strategy: String,
}

fn default_strategy() -> String {
    "domain".to_string()
}

#[derive(Clone, Deserialize, Serialize)]
struct CustomFieldRecord {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
    #[serde(default = "default_custom_field_type")]
    field_type: serde_json::Value,
}

fn default_custom_field_type() -> serde_json::Value {
    serde_json::Value::String("Text".to_string())
}

impl Zeroize for CustomFieldRecord {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.value.zeroize();
    }
}

impl Drop for CustomFieldRecord {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[derive(Clone, Deserialize)]
struct CipherRecord {
    // CipherEnvelopeData omits `id` (filename UUID is truth, D6); #[serde(default)]
    // accepts real vault envelopes while remaining compatible with test fixtures.
    #[serde(default)]
    id: Uuid,
    name: String,
    #[serde(default)]
    folder_id: Option<Uuid>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    kind: serde_json::Value,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    custom_fields: Vec<CustomFieldRecord>,
    #[serde(default)]
    totp_uri: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    uris: Vec<String>,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    deleted_at: Option<u64>,
    #[serde(default)]
    archived_at: Option<u64>,
}

struct DecryptedCipher {
    record: CipherRecord,
    cipher_type: String,
    username: Option<String>,
    password: Option<String>,
    totp: Option<String>,
    uris: Vec<CipherUri>,
}

impl Drop for DecryptedCipher {
    fn drop(&mut self) {
        self.record.name.zeroize();
        if let Some(n) = self.record.notes.as_mut() {
            n.zeroize();
        }
        if let Some(u) = self.record.username.as_mut() {
            u.zeroize();
        }
        if let Some(p) = self.record.password.as_mut() {
            p.zeroize();
        }
        if let Some(t) = self.record.totp_uri.as_mut() {
            t.zeroize();
        }
        for u in &mut self.record.uris {
            u.zeroize();
        }
        for cf in &mut self.record.custom_fields {
            cf.zeroize();
        }
        if let Some(u) = self.username.as_mut() {
            u.zeroize();
        }
        if let Some(p) = self.password.as_mut() {
            p.zeroize();
        }
        if let Some(t) = self.totp.as_mut() {
            t.zeroize();
        }
        for u in &mut self.uris {
            u.uri.zeroize();
        }
    }
}

#[derive(Serialize)]
struct CipherMetaOut {
    id: String,
    name: String,
    cipher_type: String,
    favorite: bool,
    username: Option<String>,
    totp: bool,
    totp_period: u64,
    vault_slug: String,
}

fn extract_login_fields(
    record: &CipherRecord,
) -> (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<CipherUri>,
) {
    let kind = &record.kind;
    let cipher_type = kind
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("login")
        .to_string();
    let data = kind.get("data");
    let username = data
        .and_then(|d| d.get("username"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| record.username.clone());
    let password = data
        .and_then(|d| d.get("password"))
        .and_then(|v| v.as_str())
        .map(String::from)
        .or_else(|| record.password.clone());
    let totp = data
        .and_then(|d| d.get("totp_uri").or_else(|| d.get("totp")))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .map(String::from)
        .or_else(|| {
            record
                .totp_uri
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(String::from)
        });
    let uris = data
        .and_then(|d| d.get("uris"))
        .and_then(|v| serde_json::from_value::<Vec<CipherUri>>(v.clone()).ok())
        .unwrap_or_else(|| {
            record
                .uris
                .iter()
                .map(|uri| CipherUri {
                    uri: uri.clone(),
                    match_strategy: default_strategy(),
                })
                .collect()
        });
    (cipher_type, username, password, totp, uris)
}

fn totp_period_for(totp: Option<&str>) -> u64 {
    totp.and_then(|raw| totp::parse_totp(raw).ok())
        .map(|p| p.period)
        .unwrap_or(30)
}

fn to_meta(c: &DecryptedCipher, slug: &str) -> CipherMetaOut {
    CipherMetaOut {
        id: c.record.id.to_string(),
        name: c.record.name.clone(),
        cipher_type: c.cipher_type.clone(),
        favorite: c.record.favorite,
        username: c.username.clone(),
        totp: c.totp.is_some(),
        totp_period: totp_period_for(c.totp.as_deref()),
        vault_slug: slug.to_string(),
    }
}

#[derive(Deserialize)]
struct UnlockReq {
    vault_id: String,
    #[serde(default)]
    slug: String,
    epoch: u64,
    phrase: String,
    #[serde(default)]
    recovery_kit_json: Option<String>,
    #[serde(default)]
    recovery_json: Option<String>,
    #[serde(default)]
    rk_canary_b64: Option<String>,
    #[serde(default)]
    master_password: Option<String>,
    #[serde(default)]
    kdf_params_json: Option<String>,
    #[serde(default)]
    kek_canary_b64: Option<String>,
}

impl Drop for UnlockReq {
    fn drop(&mut self) {
        self.phrase.zeroize();
        if let Some(pw) = self.master_password.as_mut() {
            pw.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct LoadCiphersReq {
    items: Vec<CipherBlobIn>,
}

#[derive(Deserialize)]
struct CipherBlobIn {
    id: String,
    envelope_b64: String,
}

#[derive(Deserialize)]
struct MatchUrlReq {
    url: String,
}

#[derive(Deserialize)]
struct SearchReq {
    query: String,
}

#[derive(Deserialize)]
struct GetCipherReq {
    id: String,
}

#[derive(Deserialize)]
struct TotpReq {
    id: String,
    now_secs: u64,
}

#[derive(Deserialize)]
struct SealLocalVaultReq {
    master_password: String,
    kdf_params_json: String,
    provider: String,
    repo: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    vault_id: String,
    provider_token: String,
    #[serde(default)]
    refresh_token: String,
}

impl Drop for SealLocalVaultReq {
    fn drop(&mut self) {
        self.master_password.zeroize();
        self.provider_token.zeroize();
        self.refresh_token.zeroize();
    }
}

#[derive(Deserialize)]
struct OpenLocalVaultReq {
    vault_id: String,
    #[serde(default)]
    slug: String,
    provider: String,
    repo: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    branch: String,
    local_salt_b64: String,
    master_password: String,
    kdf_params_json: String,
    nonce_b64: String,
    ct_b64: String,
}

impl Drop for OpenLocalVaultReq {
    fn drop(&mut self) {
        self.master_password.zeroize();
    }
}

#[derive(Deserialize)]
struct VerifyUnlockedBundleReq {
    vault_id: String,
    #[serde(default)]
    slug: String,
    epoch: u64,
    rk_canary_b64: String,
    master_password: String,
    kdf_params_json: String,
    kek_canary_b64: String,
}

impl Drop for VerifyUnlockedBundleReq {
    fn drop(&mut self) {
        self.master_password.zeroize();
    }
}

#[derive(Deserialize)]
struct BeginAccessReq {
    vault_id: String,
    epoch: u64,
    at: u64,
    master_password: String,
    kdf_params_json: String,
    kek_canary_b64: String,
}

impl Drop for BeginAccessReq {
    fn drop(&mut self) {
        self.master_password.zeroize();
    }
}

#[derive(Deserialize)]
struct CompleteAccessGrantReq {
    vault_id: String,
    #[serde(default)]
    slug: String,
    epoch: u64,
    req_id: String,
    enc_b64: String,
    rk_canary_b64: String,
}

fn install_unlocked_session(
    vault_id: Uuid,
    slug: String,
    epoch: u64,
    root_key: Zeroizing<[u8; 64]>,
    rk_canary_b64: &str,
) -> Result<String, String> {
    let rk_bytes = base64::engine::general_purpose::STANDARD
        .decode(rk_canary_b64)
        .map_err(|e| format!("rk_canary base64: {e}"))?;
    crypto::verify_rk_canary(&root_key, &rk_bytes)?;

    let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
    *guard = Some(SessionState {
        vault_id,
        slug: if slug.is_empty() {
            "standalone".to_string()
        } else {
            slug
        },
        root_key,
        ciphers: HashMap::new(),
    });

    Ok(serde_json::json!({
        "vault_id": vault_id.to_string(),
        "epoch": epoch,
    })
    .to_string())
}

pub fn handle_op(op: &str, req_json: &str) -> Result<String, String> {
    match op {
        "unlock" => {
            let req: UnlockReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let vault_id = Uuid::parse_str(&req.vault_id).map_err(|e| format!("vault_id: {e}"))?;

            let root_key = if let Some(kit) = req.recovery_kit_json.as_deref() {
                crypto::unwrap_root_from_kit(kit, vault_id, &req.phrase)?
            } else if let Some(rec) = req.recovery_json.as_deref() {
                crypto::unwrap_root_from_legacy_recovery(rec, &req.phrase)?
            } else {
                return Err("missing recovery-kit.json or recovery.json".into());
            };

            if let Some(pw) = req.master_password.as_deref().filter(|s| !s.is_empty()) {
                let kdf = req
                    .kdf_params_json
                    .as_deref()
                    .ok_or("missing kdf-params.json for password check")?;
                let kek_b64 = req
                    .kek_canary_b64
                    .as_deref()
                    .ok_or("missing kek-canary.enc for password check")?;
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(kek_b64)
                    .map_err(|e| format!("kek_canary base64: {e}"))?;
                crypto::verify_kek_canary(pw, kdf, &bytes)?;
            }

            let rk_b64 = req
                .rk_canary_b64
                .as_deref()
                .ok_or("missing rk-canary.enc")?;
            access::clear_pending_access();
            install_unlocked_session(vault_id, req.slug.clone(), req.epoch, root_key, rk_b64)
        }
        "begin_access_request" => {
            let req: BeginAccessReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            if req.master_password.is_empty() {
                return Err("master_password is required".into());
            }
            let kek = crypto::derive_kek(&req.master_password, &req.kdf_params_json)?;
            let kek_bytes = base64::engine::general_purpose::STANDARD
                .decode(&req.kek_canary_b64)
                .map_err(|e| format!("kek_canary base64: {e}"))?;
            crypto::verify_kek_canary_with_kek(&kek, &kek_bytes)?;

            let resp = access::begin_access_request(&req.vault_id, req.epoch, req.at, kek)?;
            serde_json::to_string(&resp).map_err(|e| e.to_string())
        }
        "complete_access_grant" => {
            let req: CompleteAccessGrantReq =
                serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let vault_id = Uuid::parse_str(&req.vault_id).map_err(|e| format!("vault_id: {e}"))?;
            let root_key =
                access::open_pending_grant(vault_id, req.epoch, &req.req_id, &req.enc_b64)?;
            let out = install_unlocked_session(
                vault_id,
                req.slug.clone(),
                req.epoch,
                root_key,
                &req.rk_canary_b64,
            )?;
            access::clear_pending_access();
            Ok(out)
        }
        "cancel_access_request" => {
            access::clear_pending_access();
            Ok("{\"cancelled\":true}".to_string())
        }
        "load_ciphers" => {
            let req: LoadCiphersReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_mut().ok_or("locked")?;

            let mut sgk_cache: HashMap<u64, Zeroizing<[u8; 32]>> = HashMap::new();
            let mut loaded = 0usize;
            let mut skipped = 0usize;

            session.ciphers.clear();
            for item in req.items {
                let Ok(cipher_id) = Uuid::parse_str(&item.id) else {
                    skipped += 1;
                    continue;
                };
                let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&item.envelope_b64)
                else {
                    skipped += 1;
                    continue;
                };
                let Ok(env) = crypto::deserialize_envelope(&raw) else {
                    skipped += 1;
                    continue;
                };
                let expected_aad = crypto::build_aad_for_version(
                    env.header.version,
                    session.vault_id,
                    "cipher",
                    cipher_id,
                    env.header.tier,
                    env.header.alg_id,
                    env.header.key_epoch,
                    env.header.update_seq,
                );
                if env.aad != expected_aad {
                    skipped += 1;
                    continue;
                }
                let sgk = sgk_cache
                    .entry(env.header.key_epoch)
                    .or_insert_with(|| crypto::derive_sgk(&session.root_key, env.header.key_epoch));
                let item_key = crypto::derive_item_key(sgk, cipher_id, env.header.key_epoch);
                let Ok(padded) = crypto::decrypt_aead(&item_key, &env) else {
                    skipped += 1;
                    continue;
                };
                let Ok(json_bytes) = crypto::unpad(&padded) else {
                    skipped += 1;
                    continue;
                };
                let Ok(mut record) = serde_json::from_slice::<CipherRecord>(&json_bytes) else {
                    skipped += 1;
                    continue;
                };
                record.id = cipher_id;
                if record.deleted_at.is_some() || record.archived || record.archived_at.is_some() {
                    continue;
                }
                let (cipher_type, username, password, totp, uris) = extract_login_fields(&record);
                session.ciphers.insert(
                    cipher_id,
                    DecryptedCipher {
                        record,
                        cipher_type,
                        username,
                        password,
                        totp,
                        uris,
                    },
                );
                loaded += 1;
            }
            Ok(serde_json::json!({ "loaded": loaded, "skipped": skipped }).to_string())
        }
        "match_url" => {
            let req: MatchUrlReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_ref().ok_or("locked")?;

            let mut matches: Vec<CipherMetaOut> = session
                .ciphers
                .values()
                .filter(|c| {
                    c.uris
                        .iter()
                        .any(|u| uri_match::uri_matches(&u.match_strategy, &u.uri, &req.url))
                })
                .map(|c| to_meta(c, &session.slug))
                .collect();
            matches.sort_by(|a, b| {
                b.favorite
                    .cmp(&a.favorite)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            Ok(serde_json::json!({
                "matches": matches,
                "vaults": [{ "slug": session.slug, "display_name": session.slug, "presence": "unlocked", "unlocked": true }],
            })
            .to_string())
        }
        "search" => {
            let req: SearchReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_ref().ok_or("locked")?;
            let q = req.query.trim().to_lowercase();

            let mut results: Vec<CipherMetaOut> = session
                .ciphers
                .values()
                .filter(|c| {
                    q.is_empty()
                        || c.record.name.to_lowercase().contains(&q)
                        || c.username
                            .as_deref()
                            .is_some_and(|u| u.to_lowercase().contains(&q))
                        || c.uris.iter().any(|u| u.uri.to_lowercase().contains(&q))
                })
                .map(|c| to_meta(c, &session.slug))
                .collect();
            results.sort_by(|a, b| {
                b.favorite
                    .cmp(&a.favorite)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            Ok(serde_json::json!({ "ciphers": results }).to_string())
        }
        "get_cipher" => {
            let req: GetCipherReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let cipher_id = Uuid::parse_str(&req.id).map_err(|e| format!("cipher id: {e}"))?;
            let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_ref().ok_or("locked")?;
            let c = session.ciphers.get(&cipher_id).ok_or("cipher not found")?;

            Ok(serde_json::json!({
                "id": c.record.id.to_string(),
                "name": c.record.name,
                "cipher_type": c.cipher_type,
                "folder_id": c.record.folder_id.map(|f| f.to_string()),
                "favorite": c.record.favorite,
                "username": c.username,
                "password": c.password,
                "totp": c.totp.is_some(),
                "totp_period": totp_period_for(c.totp.as_deref()),
                "notes": c.record.notes,
                "custom_fields": c.record.custom_fields,
                "kind": c.record.kind,
                "vault_slug": session.slug,
            })
            .to_string())
        }
        "totp_code" => {
            let req: TotpReq = serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let cipher_id = Uuid::parse_str(&req.id).map_err(|e| format!("cipher id: {e}"))?;
            let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_ref().ok_or("locked")?;
            let c = session.ciphers.get(&cipher_id).ok_or("cipher not found")?;
            let raw_totp = c.totp.as_deref().ok_or("entry has no TOTP configured")?;
            let params = totp::parse_totp(raw_totp)?;
            let (code, period, expires_at) = totp::generate_totp_at(&params, req.now_secs);
            let remaining = expires_at.saturating_sub(req.now_secs);
            Ok(serde_json::json!({
                "code": code,
                "period": period,
                "expires_at": expires_at,
                "remaining": remaining,
            })
            .to_string())
        }
        "seal_local_vault" => {
            let req: SealLocalVaultReq =
                serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            if req.master_password.is_empty() {
                return Err("master password is required to remember this vault".into());
            }
            let guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_ref().ok_or("locked")?;
            let vault_id_str = if req.vault_id.is_empty() {
                session.vault_id.to_string()
            } else {
                req.vault_id.clone()
            };
            let (local_salt_b64, nonce_b64, ct_b64) = crypto::seal_local_vault(
                &session.root_key,
                &req.provider_token,
                &req.refresh_token,
                &req.provider,
                &req.repo,
                &req.base_url,
                &req.branch,
                &vault_id_str,
                &req.master_password,
                &req.kdf_params_json,
            )?;
            Ok(serde_json::json!({
                "local_salt_b64": local_salt_b64,
                "nonce_b64": nonce_b64,
                "ct_b64": ct_b64,
            })
            .to_string())
        }
        "open_local_vault" => {
            let req: OpenLocalVaultReq =
                serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let vault_id = Uuid::parse_str(&req.vault_id).map_err(|e| format!("vault_id: {e}"))?;
            let (root_key, provider_token, refresh_token) = crypto::open_local_vault(
                &req.master_password,
                &req.kdf_params_json,
                &req.local_salt_b64,
                &req.provider,
                &req.repo,
                &req.base_url,
                &req.branch,
                &req.vault_id,
                &req.nonce_b64,
                &req.ct_b64,
            )?;
            let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            *guard = Some(SessionState {
                vault_id,
                slug: if req.slug.is_empty() {
                    "standalone".to_string()
                } else {
                    req.slug.clone()
                },
                root_key,
                ciphers: HashMap::new(),
            });
            Ok(serde_json::json!({
                "provider_token": &*provider_token,
                "refresh_token": &*refresh_token,
            })
            .to_string())
        }
        "verify_unlocked_bundle" => {
            let req: VerifyUnlockedBundleReq =
                serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            let vault_id = Uuid::parse_str(&req.vault_id).map_err(|e| format!("vault_id: {e}"))?;
            let rk_bytes = base64::engine::general_purpose::STANDARD
                .decode(&req.rk_canary_b64)
                .map_err(|e| format!("rk_canary base64: {e}"))?;
            let kek_bytes = base64::engine::general_purpose::STANDARD
                .decode(&req.kek_canary_b64)
                .map_err(|e| format!("kek_canary base64: {e}"))?;
            let mut guard = SESSION.lock().map_err(|_| "session lock poisoned")?;
            let session = guard.as_mut().ok_or("locked")?;
            if session.vault_id != vault_id {
                return Err("vault_id mismatch".into());
            }
            if !req.slug.is_empty() {
                session.slug = req.slug.clone();
            }
            crypto::verify_rk_canary(&session.root_key, &rk_bytes)?;
            crypto::verify_kek_canary(&req.master_password, &req.kdf_params_json, &kek_bytes)?;
            Ok(serde_json::json!({
                "vault_id": vault_id.to_string(),
                "epoch": req.epoch,
            })
            .to_string())
        }
        "wipe" => {
            access::clear_pending_access();
            tether::reset();
            if let Ok(mut guard) = SESSION.lock() {
                *guard = None;
            }
            Ok("{\"wiped\":true}".to_string())
        }
        op if op.starts_with("tether_") => {
            let req: serde_json::Value =
                serde_json::from_str(req_json).map_err(|e| e.to_string())?;
            tether::handle_tether_op(op, &req)
        }
        _ => Err(format!("unknown op: {op}")),
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bw_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[unsafe(no_mangle)]
/// Zeroizes and frees a buffer handed out by [`bw_alloc`].
///
/// # Safety
///
/// `ptr` must be a pointer returned by [`bw_alloc`] (or a previous
/// `bw_dealloc` target that has not been freed since) and `len` must be
/// the length that was passed when it was allocated.
pub unsafe extern "C" fn bw_dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        unsafe {
            std::slice::from_raw_parts_mut(ptr, len).zeroize();
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

#[unsafe(no_mangle)]
/// Runs one operation and returns a packed `(ptr << 32) | len` result
/// buffer freed by [`bw_free_result`].
///
/// # Safety
///
/// `op_ptr`/`req_ptr` must point to `op_len`/`req_len` readable bytes for
/// the duration of the call.
pub unsafe extern "C" fn bw_call(
    op_ptr: *const u8,
    op_len: usize,
    req_ptr: *const u8,
    req_len: usize,
) -> u64 {
    let op_bytes = unsafe { std::slice::from_raw_parts(op_ptr, op_len) };
    let req_bytes = unsafe { std::slice::from_raw_parts(req_ptr, req_len) };
    let out = match (
        std::str::from_utf8(op_bytes),
        std::str::from_utf8(req_bytes),
    ) {
        (Ok(op), Ok(req)) => match handle_op(op, req) {
            Ok(payload) => serde_json::json!({ "ok": true, "payload": payload }).to_string(),
            Err(error) => serde_json::json!({ "ok": false, "error": error }).to_string(),
        },
        _ => serde_json::json!({ "ok": false, "error": "invalid utf-8 input" }).to_string(),
    };
    let boxed = out.into_bytes().into_boxed_slice();
    let len = boxed.len() as u32;
    let ptr = Box::into_raw(boxed) as *mut u8 as u32;
    ((ptr as u64) << 32) | (len as u64)
}

#[unsafe(no_mangle)]
/// Zeroizes and frees a result buffer returned by [`bw_call`].
///
/// # Safety
///
/// `ptr` must be the packed pointer from [`bw_call`] with its exact `len`,
/// and each result buffer must be freed at most once.
pub unsafe extern "C" fn bw_free_result(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        unsafe {
            std::slice::from_raw_parts_mut(ptr, len).zeroize();
            let _ = Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len));
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn bw_wipe() {
    let _ = handle_op("wipe", "{}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use bip39::Mnemonic;
    use hkdf::Hkdf;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{Deserializable, OpModeS, Serializable, aead::AesGcm256, kdf::HkdfSha256};
    use sha2::Sha256;

    fn test_envelope(
        key: &[u8; 32],
        vault_id: Uuid,
        obj_type: &str,
        obj_id: Uuid,
        epoch: u64,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let mut padded = Vec::with_capacity(5120);
        padded.extend_from_slice(&(plaintext.len() as u32).to_le_bytes());
        padded.extend_from_slice(plaintext);
        padded.resize(5120, 0);

        let aad =
            crypto::build_aad_for_version(4, vault_id, obj_type, obj_id, Some(1), 1, epoch, 1);
        let nonce = [7u8; 12];
        let cipher = Aes256Gcm::new_from_slice(key).unwrap();
        let ct_tag = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &padded,
                    aad: &aad,
                },
            )
            .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);

        let mut out = Vec::new();
        out.push(4);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&epoch.to_le_bytes());
        out.extend_from_slice(&1u64.to_le_bytes());
        out.push(1);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(aad.len() as u16).to_le_bytes());
        out.extend_from_slice(&aad);
        out.extend_from_slice(tag);
        out.extend_from_slice(ct);
        out
    }

    #[test]
    fn full_unlock_decrypt_match_totp_and_wipe() {
        let _ = handle_op("wipe", "{}");
        let entropy = [0x42u8; 32];
        let phrase = Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let (classic_priv, _) = crypto::phrase_to_keys(&phrase).unwrap();
        let classic_pub = x25519_dalek::PublicKey::from(&classic_priv);

        let vault_id = Uuid::from_bytes([1u8; 16]);
        let root_key = [0x11u8; 64];

        // Wrap RootKey with classic HPKE v2 (same as demo-data recovery-kit.json)
        let recip_pub =
            <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(classic_pub.as_bytes())
                .unwrap();
        let (encapped, ct_tag) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &recip_pub,
            b"baluard-hpke-wrap-v2",
            &root_key,
            b"baluard-keywrap/space-recovery-kit",
        )
        .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);

        let hk = Hkdf::<Sha256>::new(None, &root_key);
        let mut check_key = [0u8; 32];
        hk.expand(b"baluard-kit-root-check-v1", &mut check_key)
            .unwrap();
        let check_msg = format!(
            "{}|{}||1700000000",
            vault_id,
            hex::encode(classic_pub.as_bytes())
        );
        let check_nonce = [3u8; 12];
        let check_ct_tag = Aes256Gcm::new_from_slice(&check_key)
            .unwrap()
            .encrypt(
                &Nonce::from(check_nonce),
                Payload {
                    msg: check_msg.as_bytes(),
                    aad: b"space-recovery-kit",
                },
            )
            .unwrap();
        let (c_ct, c_tag) = check_ct_tag.split_at(check_ct_tag.len() - 16);
        let root_check = format!(
            "{}:{}:{}",
            hex::encode(check_nonce),
            hex::encode(c_ct),
            hex::encode(c_tag)
        );

        let kit_json = serde_json::json!({
            "format": 2,
            "vault_id": vault_id.to_string(),
            "recipient_pub": hex::encode(classic_pub.as_bytes()),
            "ephemeral_pub": hex::encode(encapped.to_bytes()),
            "encrypted_key": hex::encode(ct),
            "tag": hex::encode(tag),
            "created_at": 1700000000u64,
            "root_check": root_check,
        })
        .to_string();

        let rk_canary_b64 = make_rk_canary(&root_key);

        // Missing rk-canary.enc must fail closed.
        assert!(
            handle_op(
                "unlock",
                &serde_json::json!({
                    "vault_id": vault_id.to_string(),
                    "slug": "personal",
                    "epoch": 1,
                    "phrase": phrase,
                    "recovery_kit_json": kit_json,
                })
                .to_string(),
            )
            .is_err()
        );

        let unlock_res = handle_op(
            "unlock",
            &serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "personal",
                "epoch": 1,
                "phrase": phrase,
                "recovery_kit_json": kit_json,
                "rk_canary_b64": rk_canary_b64,
            })
            .to_string(),
        );
        assert!(unlock_res.is_ok(), "unlock failed: {unlock_res:?}");

        let cipher_id = Uuid::from_bytes([2u8; 16]);
        let sgk = crypto::derive_sgk(&root_key, 1);
        let item_key = crypto::derive_item_key(&sgk, cipher_id, 1);
        let cipher_json = serde_json::json!({
            "id": cipher_id.to_string(),
            "name": "GitHub",
            "favorite": true,
            "kind": {
                "type": "login",
                "data": {
                    "username": "esteban",
                    "password": "correct-horse-battery-staple",
                    "totp": "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                    "uris": [{ "uri": "https://github.com/login", "match_strategy": "domain" }]
                }
            }
        })
        .to_string();
        let env = test_envelope(
            &item_key,
            vault_id,
            "cipher",
            cipher_id,
            1,
            cipher_json.as_bytes(),
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(&env);

        let loaded = handle_op(
            "load_ciphers",
            &serde_json::json!({
                "items": [{ "id": cipher_id.to_string(), "envelope_b64": b64 }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(loaded.contains("\"loaded\":1"));

        let matched =
            handle_op("match_url", r#"{"url":"https://gist.github.com/esteban"}"#).unwrap();
        assert!(matched.contains("GitHub"));
        assert!(!matched.contains("correct-horse-battery-staple"));

        let got = handle_op(
            "get_cipher",
            &serde_json::json!({ "id": cipher_id.to_string() }).to_string(),
        )
        .unwrap();
        assert!(got.contains("correct-horse-battery-staple"));

        let totp = handle_op(
            "totp_code",
            &serde_json::json!({ "id": cipher_id.to_string(), "now_secs": 59 }).to_string(),
        )
        .unwrap();
        assert!(totp.contains("\"code\":\"287082\""));

        let _ = handle_op("wipe", "{}");
        assert!(handle_op("match_url", r#"{"url":"https://github.com"}"#).is_err());
    }

    fn make_rk_canary(root_key: &[u8; 64]) -> String {
        let hk = Hkdf::<Sha256>::new(None, root_key);
        let mut canary_key = [0u8; 32];
        hk.expand(b"baluard-rk-canary-v1", &mut canary_key).unwrap();
        let nonce = [5u8; 12];
        let aad = b"baluard-rk-canary-v1";
        let ct_tag = Aes256Gcm::new_from_slice(&canary_key)
            .unwrap()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"baluard-rk-ok",
                    aad,
                },
            )
            .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
        let mut out = Vec::new();
        out.push(4);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.push(0);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&(aad.len() as u16).to_le_bytes());
        out.extend_from_slice(aad);
        out.extend_from_slice(tag);
        out.extend_from_slice(ct);
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    #[test]
    fn kek_canary_and_bounds_and_legacy_recovery() {
        let _ = handle_op("wipe", "{}");
        let entropy = [0x24u8; 32];
        let phrase = Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let (classic_priv, _) = crypto::phrase_to_keys(&phrase).unwrap();
        let classic_pub = x25519_dalek::PublicKey::from(&classic_priv);

        let vault_id = Uuid::from_bytes([9u8; 16]);
        let root_key = [0x33u8; 64];
        let rk_canary_b64 = make_rk_canary(&root_key);

        let recip_pub =
            <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(classic_pub.as_bytes())
                .unwrap();
        let (encapped, ct_tag) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &recip_pub,
            b"baluard-hpke-wrap-v2",
            &root_key,
            b"baluard-keywrap/recovery-keywrap",
        )
        .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
        let rec_json = serde_json::json!({
            "ephemeral_public": hex::encode(encapped.to_bytes()),
            "encrypted_key": hex::encode(ct),
            "tag": hex::encode(tag),
        })
        .to_string();

        // Build kek-canary with valid bounded Argon2id params.
        let salt = [0x55u8; 32];
        let kdf_params = serde_json::json!({
            "kdf": "argon2id",
            "memory_kib": 19456u32,
            "time_cost": 1u32,
            "parallelism": 1u32,
            "salt": hex::encode(salt),
        })
        .to_string();
        let argon = argon2::Argon2::new(
            argon2::Algorithm::Argon2id,
            argon2::Version::V0x13,
            argon2::Params::new(19456, 1, 1, Some(32)).unwrap(),
        );
        let mut kek = [0u8; 32];
        argon
            .hash_password_into(b"hunter2", &salt, &mut kek)
            .unwrap();
        let hk = Hkdf::<Sha256>::new(None, &kek);
        let mut sk = [0u8; 32];
        hk.expand(b"baluard-session-v1", &mut sk).unwrap();
        let nonce = [8u8; 12];
        let aad = b"baluard-kek-canary-v1";
        let kct_tag = Aes256Gcm::new_from_slice(&sk)
            .unwrap()
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: b"baluard-kek-ok",
                    aad,
                },
            )
            .unwrap();
        let (kct, ktag) = kct_tag.split_at(kct_tag.len() - 16);
        let mut kenv = Vec::new();
        kenv.push(4);
        kenv.extend_from_slice(&1u16.to_le_bytes());
        kenv.extend_from_slice(&0u64.to_le_bytes());
        kenv.extend_from_slice(&0u64.to_le_bytes());
        kenv.push(0);
        kenv.extend_from_slice(&nonce);
        kenv.extend_from_slice(&(aad.len() as u16).to_le_bytes());
        kenv.extend_from_slice(aad);
        kenv.extend_from_slice(ktag);
        kenv.extend_from_slice(kct);
        let kek_b64 = base64::engine::general_purpose::STANDARD.encode(kenv);

        // Wrong master password fails closed.
        assert!(
            handle_op(
                "unlock",
                &serde_json::json!({
                    "vault_id": vault_id.to_string(),
                    "epoch": 1,
                    "phrase": phrase,
                    "recovery_json": rec_json,
                    "rk_canary_b64": rk_canary_b64,
                    "master_password": "wrong",
                    "kdf_params_json": kdf_params,
                    "kek_canary_b64": kek_b64,
                })
                .to_string(),
            )
            .is_err()
        );

        // Hostile Argon2 memory_kib fails closed.
        let bad_kdf = serde_json::json!({
            "kdf": "argon2id",
            "memory_kib": 1_048_576u32,
            "time_cost": 1u32,
            "parallelism": 1u32,
            "salt": hex::encode(salt),
        })
        .to_string();
        assert!(
            handle_op(
                "unlock",
                &serde_json::json!({
                    "vault_id": vault_id.to_string(),
                    "epoch": 1,
                    "phrase": phrase,
                    "recovery_json": rec_json,
                    "rk_canary_b64": rk_canary_b64,
                    "master_password": "hunter2",
                    "kdf_params_json": bad_kdf,
                    "kek_canary_b64": kek_b64,
                })
                .to_string(),
            )
            .is_err()
        );

        // Valid legacy recovery + valid master password succeeds.
        assert!(
            handle_op(
                "unlock",
                &serde_json::json!({
                    "vault_id": vault_id.to_string(),
                    "epoch": 1,
                    "phrase": phrase,
                    "recovery_json": rec_json,
                    "rk_canary_b64": rk_canary_b64,
                    "master_password": "hunter2",
                    "kdf_params_json": kdf_params,
                    "kek_canary_b64": kek_b64,
                })
                .to_string(),
            )
            .is_ok()
        );

        // Tampered cipher blob increments skipped rather than panicking or loading.
        let bad_b64 = base64::engine::general_purpose::STANDARD.encode(b"tampered");
        let loaded = handle_op(
            "load_ciphers",
            &serde_json::json!({
                "items": [{ "id": Uuid::from_bytes([3u8; 16]).to_string(), "envelope_b64": bad_b64 }]
            })
            .to_string(),
        )
        .unwrap();
        assert!(loaded.contains("\"skipped\":1"));
        // Seal local vault, wipe, then open with master password only + verify bundle.
        let sealed_json = handle_op(
            "seal_local_vault",
            &serde_json::json!({
                "master_password": "hunter2",
                "kdf_params_json": kdf_params,
                "provider": "github",
                "repo": "alice/vault",
                "base_url": "https://api.github.com",
                "branch": "main",
                "vault_id": vault_id.to_string(),
                "provider_token": "tok_example",
                "refresh_token": "ref_example",
            })
            .to_string(),
        )
        .unwrap();
        let sealed: serde_json::Value = serde_json::from_str(&sealed_json).unwrap();
        assert!(sealed["local_salt_b64"].as_str().unwrap().len() > 10);
        let _ = handle_op("wipe", "{}");

        // Wrong password fails closed with generic error.
        let wrong_pw = handle_op(
            "open_local_vault",
            &serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "my-vault",
                "provider": "github",
                "repo": "alice/vault",
                "base_url": "https://api.github.com",
                "branch": "main",
                "local_salt_b64": sealed["local_salt_b64"],
                "master_password": "wrong",
                "kdf_params_json": kdf_params,
                "nonce_b64": sealed["nonce_b64"],
                "ct_b64": sealed["ct_b64"],
            })
            .to_string(),
        )
        .unwrap_err();
        assert_eq!(wrong_pw, "Wrong master password or corrupted local vault.");

        // Tampering with repo, base_url, or branch fails closed.
        for (field, bad_val) in [
            ("repo", "evil/vault"),
            ("base_url", "https://evil.example.com"),
            ("branch", "evil-branch"),
        ] {
            let mut req = serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "my-vault",
                "provider": "github",
                "repo": "alice/vault",
                "base_url": "https://api.github.com",
                "branch": "main",
                "local_salt_b64": sealed["local_salt_b64"],
                "master_password": "hunter2",
                "kdf_params_json": kdf_params,
                "nonce_b64": sealed["nonce_b64"],
                "ct_b64": sealed["ct_b64"],
            });
            req[field] = serde_json::Value::String(bad_val.to_string());
            assert!(handle_op("open_local_vault", &req.to_string()).is_err());
        }

        // Corrupt/truncated nonce collapses to the same fail-closed error.
        let bad_nonce = handle_op(
            "open_local_vault",
            &serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "my-vault",
                "provider": "github",
                "repo": "alice/vault",
                "base_url": "https://api.github.com",
                "branch": "main",
                "local_salt_b64": sealed["local_salt_b64"],
                "master_password": "hunter2",
                "kdf_params_json": kdf_params,
                "nonce_b64": "AAAA",
                "ct_b64": sealed["ct_b64"],
            })
            .to_string(),
        )
        .unwrap_err();
        assert_eq!(bad_nonce, "Wrong master password or corrupted local vault.");

        // Valid open + verify_unlocked_bundle succeeds.
        let opened_json = handle_op(
            "open_local_vault",
            &serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "my-vault",
                "provider": "github",
                "repo": "alice/vault",
                "base_url": "https://api.github.com",
                "branch": "main",
                "local_salt_b64": sealed["local_salt_b64"],
                "master_password": "hunter2",
                "kdf_params_json": kdf_params,
                "nonce_b64": sealed["nonce_b64"],
                "ct_b64": sealed["ct_b64"],
            })
            .to_string(),
        )
        .unwrap();
        let opened: serde_json::Value = serde_json::from_str(&opened_json).unwrap();
        assert_eq!(opened["provider_token"], "tok_example");
        assert_eq!(opened["refresh_token"], "ref_example");

        assert!(
            handle_op(
                "verify_unlocked_bundle",
                &serde_json::json!({
                    "vault_id": vault_id.to_string(),
                    "slug": "my-vault",
                    "epoch": 1,
                    "rk_canary_b64": rk_canary_b64,
                    "master_password": "hunter2",
                    "kdf_params_json": kdf_params,
                    "kek_canary_b64": kek_b64,
                })
                .to_string(),
            )
            .is_ok()
        );
        let _ = handle_op("wipe", "{}");
    }

    #[test]
    fn load_ciphers_accepts_core_envelope_without_id_and_totp_uri() {
        let _ = handle_op("wipe", "{}");
        let entropy = [0x33u8; 32];
        let phrase = Mnemonic::from_entropy(&entropy).unwrap().to_string();
        let (classic_priv, _) = crypto::phrase_to_keys(&phrase).unwrap();
        let classic_pub = x25519_dalek::PublicKey::from(&classic_priv);

        let vault_id = Uuid::from_u128(0x1111_2222_3333_4444_5555_6666_7777_8888);
        let cipher_id = Uuid::from_u128(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111);
        let archived_id = Uuid::from_u128(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_2222);
        let root_key = [0x66u8; 64];
        let rk_canary = make_rk_canary(&root_key);

        let recip_pub =
            <X25519HkdfSha256 as hpke::kem::Kem>::PublicKey::from_bytes(classic_pub.as_bytes())
                .unwrap();
        let (encapped, ct_tag) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, X25519HkdfSha256>(
            &OpModeS::Base,
            &recip_pub,
            b"baluard-hpke-wrap-v2",
            &root_key,
            b"baluard-keywrap/recovery-keywrap",
        )
        .unwrap();
        let (ct, tag) = ct_tag.split_at(ct_tag.len() - 16);
        let rec_json = serde_json::json!({
            "ephemeral_public": hex::encode(encapped.to_bytes()),
            "encrypted_key": hex::encode(ct),
            "tag": hex::encode(tag),
        })
        .to_string();

        handle_op(
            "unlock",
            &serde_json::json!({
                "vault_id": vault_id.to_string(),
                "slug": "prod-vault",
                "epoch": 1,
                "phrase": phrase,
                "recovery_json": rec_json,
                "rk_canary_b64": rk_canary,
            })
            .to_string(),
        )
        .unwrap();

        let sgk = crypto::derive_sgk(&root_key, 1);
        let item_key = crypto::derive_item_key(&sgk, cipher_id, 1);
        let archived_key = crypto::derive_item_key(&sgk, archived_id, 1);

        // Matches baluard_core::types::CipherEnvelopeData (no `id`, `totp_uri` inside LoginData, `archived` bool).
        let core_json = serde_json::json!({
            "name": "Example Corp",
            "folder_id": null,
            "kind": {
                "type": "login",
                "data": {
                    "username": "alice@example.com",
                    "password": "s3cr3t-password",
                    "uris": [{ "uri": "https://example.com", "match_strategy": "domain" }],
                    "totp_uri": "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=30"
                }
            },
            "favorite": false,
            "reprompt": false,
            "notes": null,
            "created_at": 1700000000,
            "updated_at": 1700000000,
            "archived": false,
            "tags": [],
            "schema": 1
        })
        .to_string();

        let archived_json = serde_json::json!({
            "name": "Old Entry",
            "kind": { "type": "login", "data": { "username": "old", "password": "old", "uris": [] } },
            "created_at": 1700000000,
            "updated_at": 1700000000,
            "archived": true
        })
        .to_string();

        let env = test_envelope(
            &item_key,
            vault_id,
            "cipher",
            cipher_id,
            1,
            core_json.as_bytes(),
        );
        let archived_env = test_envelope(
            &archived_key,
            vault_id,
            "cipher",
            archived_id,
            1,
            archived_json.as_bytes(),
        );

        let loaded = handle_op(
            "load_ciphers",
            &serde_json::json!({
                "items": [
                    {
                        "id": cipher_id.to_string(),
                        "envelope_b64": base64::engine::general_purpose::STANDARD.encode(&env),
                    },
                    {
                        "id": archived_id.to_string(),
                        "envelope_b64": base64::engine::general_purpose::STANDARD.encode(&archived_env),
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&loaded).unwrap();
        assert_eq!(parsed["loaded"], 1);
        assert_eq!(parsed["skipped"], 0);

        let matched = handle_op("match_url", r#"{"url":"https://app.example.com"}"#).unwrap();
        assert!(matched.contains("Example Corp"));

        let got = handle_op(
            "get_cipher",
            &serde_json::json!({ "id": cipher_id.to_string() }).to_string(),
        )
        .unwrap();
        assert!(got.contains("s3cr3t-password"));

        let totp = handle_op(
            "totp_code",
            &serde_json::json!({ "id": cipher_id.to_string(), "now_secs": 59 }).to_string(),
        )
        .unwrap();
        assert!(totp.contains("\"code\":\"287082\""));

        let _ = handle_op("wipe", "{}");
    }
}
