//! Bridge routing policy, extracted from `baluard-daemon/src/handler.rs`
//! (ADR 0114 work item 0).
//!
//! Every gate a browser-extension request passes — allowlist membership,
//! read caps, Decision 7 write fences, slug scoping, origin binding, fill
//! shaping — lives HERE, transport-neutral: the policy routes through
//! [`BridgeDispatcher`], implemented by the daemon (socket path) and by
//! mobile (UniFFI ops). The runtime bridge registry
//! ([`crate::bridge::BridgeRegistry`]) holds the tokens and caps this
//! module charges.

use baluard_core::bridge::PairingId;
use baluard_proto::{GatewayRequest, GatewayResponse};

use crate::host::SharedVaultHost;
use crate::state::SharedVaultState;

// ---------------------------------------------------------------------------
// Response builders (mirror the daemon's ok_resp / err_response).

fn ok_resp(payload: impl Into<String>, token: Option<&str>) -> GatewayResponse {
    GatewayResponse {
        success: true,
        error_message: String::new(),
        payload: payload.into(),
        session_token: token.unwrap_or("").to_string(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
        ipc_min_version: baluard_core::IPC_PROTOCOL_MIN,
        ipc_max_version: baluard_core::IPC_PROTOCOL_MAX,
        mutated: false,
    }
}

fn err_response(msg: impl Into<String>) -> GatewayResponse {
    GatewayResponse {
        success: false,
        error_message: msg.into(),
        payload: String::new(),
        session_token: String::new(),
        ipc_version: baluard_core::IPC_PROTOCOL_VERSION,
        ipc_min_version: baluard_core::IPC_PROTOCOL_MIN,
        ipc_max_version: baluard_core::IPC_PROTOCOL_MAX,
        mutated: false,
    }
}

// ---------------------------------------------------------------------------
// Transport-neutral dispatch.

/// The per-vault dispatcher behind the bridge policy: given a request whose
/// `session_token` has already been stamped for the target vault, execute it
/// against that vault and return the IPC-shaped response.
///
/// The daemon implements this by delegating to its full action router
/// (`route_request`); mobile implements it by mapping the allowlisted
/// actions onto its in-process `VaultState` UniFFI ops. Implementers MUST
/// keep the response shape identical across transports — the browser
/// extension parses it without knowing which one answered.
pub trait BridgeDispatcher: Sync {
    fn dispatch(
        &self,
        req: GatewayRequest,
        state: &SharedVaultState,
    ) -> impl std::future::Future<Output = GatewayResponse> + Send;
}

// ---------------------------------------------------------------------------
// Merge fan-out (shared by bridge.match, passkey.list, and vault.search).

pub struct MergeFanoutRow {
    pub meta: serde_json::Value,
    pub eligible: bool,
    pub state: Option<SharedVaultState>,
}

pub async fn merge_fanout_rows(host: &SharedVaultHost) -> Vec<MergeFanoutRow> {
    let registry = baluard_core::vault::registry::VaultRegistry::load_locked().ok();
    let rows = host.list().await;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let eligible = registry
            .as_ref()
            .map(|r| r.merge_eligible(&row.slug))
            .unwrap_or(false);
        let state = if eligible && row.presence == "unlocked" {
            host.get(&row.slug).await
        } else {
            None
        };
        // Only locked Spaces can carry a removal notice - an unlocked one
        // has already been pulled past it (sync-lag boundary, plan section 5).
        let removed = row.presence != "unlocked"
            && row.space
            && registry
                .as_ref()
                .and_then(|r| r.get(&row.slug))
                .map(|entry| vault_removal_notice(&entry.path))
                .unwrap_or(false);
        out.push(MergeFanoutRow {
            meta: serde_json::json!({
                "slug": row.slug,
                "display_name": row.display_name,
                "space": row.space,
                "active": row.active,
                "presence": row.presence,
                "removed": removed,
            }),
            eligible,
            state,
        });
    }
    out
}

/// Removal notice probe: a removed member's marker file in the vault.
/// Fails open to false so a missing or damaged marker never lies.
fn vault_removal_notice(vault_path: &std::path::Path) -> bool {
    use baluard_core::vault::members::{member_file_by_id, member_id_for_device};
    let Ok(raw) = std::fs::read_to_string(vault_path.join("meta/device-id")) else {
        return false;
    };
    let Ok(device_id) = uuid::Uuid::parse_str(raw.trim()) else {
        return false;
    };
    let Some(member_id) = member_id_for_device(vault_path, device_id) else {
        return false;
    };
    member_file_by_id(vault_path, member_id)
        .map(|row| row.removed.is_some())
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// Policy classification + gates.

/// Where an allowlisted bridge action's `vault_slug` may target a sibling
/// vault. Reads REQUIRE the page URL for origin binding; provider passkey
/// ceremonies are exempt because the origin and the credential id are
/// validated Rust-side against the target vault's index; writes carry no
/// page URL — the C21 preservation gate re-checks the target vault after
/// the rebind (ADR 0098).
pub enum SlugScope {
    Read,
    Write,
    Passkey,
    None,
}

pub fn slug_scope_kind(action: &str) -> SlugScope {
    match action {
        "vault.get" | "cipher.totp_code" => SlugScope::Read,
        "vault.add" | "vault.update" => SlugScope::Write,
        "passkey.provider_register"
        | "passkey.provider_assert"
        | "passkey.store_registered"
        | "passkey.consume_assertion"
        | "passkey.verify" => SlugScope::Passkey,
        _ => SlugScope::None,
    }
}

/// D21: bridge actions that MUTATE vault data ride the desktop session's
/// write scope — a Viewer or half-joined member must not mint entries or
/// bump counters from the extension. Ceremony creation signs but does not
/// mutate, so it stays ungated.
pub fn bridge_write_gated(action: &str) -> bool {
    matches!(
        action,
        "vault.add" | "vault.update" | "passkey.store_registered" | "passkey.consume_assertion"
    )
}

// ---------------------------------------------------------------------------
// Bridge route.

/// Full bridge request policy + dispatch. Behavior-identical to the former
/// daemon `route_bridge_request`; the only structural change is that the
/// final per-vault execution goes through the [`BridgeDispatcher`].
pub async fn route_bridge_request<D: BridgeDispatcher>(
    req: GatewayRequest,
    host: &SharedVaultHost,
    pairing_id: PairingId,
    dispatcher: &D,
) -> GatewayResponse {
    use crate::bridge as br;

    log::debug!(
        "[daemon] <- action={} kind=Bridge pairing_id={}",
        req.action,
        pairing_id
    );

    // 1. Allowlist.
    if !br::BridgeRegistry::action_allowed(&req.action) {
        log::warn!(
            "[daemon] bridge token denied non-allowlisted action '{}'",
            req.action
        );
        return err_response(format!(
            "action '{}' not permitted for bridge token",
            req.action
        ));
    }

    // 2. Rate-cap secret reads, TOTP derivation, and assertion minting.
    let is_capped = matches!(
        req.action.as_str(),
        "vault.get" | "cipher.totp_code" | "passkey.provider_assert" | "passkey.verify"
    );
    if is_capped {
        let (allowed, snapshot) = host
            .bridge()
            .write()
            .await
            .charge_read_in_memory(&pairing_id);
        if let Some((pid, stamps)) = snapshot {
            let _ = tokio::task::spawn_blocking(move || {
                crate::bridge::persist_pairing_read_stamps(&pid, &stamps);
            })
            .await;
        }
        if !allowed {
            log::warn!(
                "[daemon] bridge pairing {} exceeded read cap; auto-revoking",
                pairing_id
            );
            let _ = host.bridge().write().await.revoke(&pairing_id);
            return err_response("rate-limited: pairing revoked");
        }
    }
    if matches!(
        req.action.as_str(),
        "bridge.match" | "bridge.search" | "passkey.list"
    ) && !host.bridge().write().await.charge_match(&pairing_id)
    {
        return err_response("rate-limited: too many match requests");
    }

    // 3. vault.update/add field gate: Decision 7 allowlist. H1 (D81
    //    review): the old denylist admitted every field a future cipher
    //    type adds, so a SigningKey private key would have crossed.
    if matches!(req.action.as_str(), "vault.update" | "vault.add")
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&req.payload)
    {
        let is_add = req.action.as_str() == "vault.add";
        if let Some(reason) = bridge_write_outside_decision_seven(&v, is_add) {
            log::warn!("[daemon] bridge token denied a write outside Decision 7");
            return err_response(reason);
        }
    }

    // 3d. G24 §4.7 v2: the extension asks the desktop to unlock a vault.
    //     Works pre-unlock by design; the desktop polls, shows the ask, and
    //     the user's approval IS the unlock (no unlock route ever accepts a
    //     master password from the extension). Only merge-eligible vaults
    //     may be requested; a newer request supersedes.
    if req.action.as_str() == "bridge.request_unlock" {
        let slug = serde_json::from_str::<serde_json::Value>(&req.payload)
            .ok()
            .and_then(|v| v.get("slug").and_then(|x| x.as_str()).map(String::from))
            .unwrap_or_default();
        if slug.is_empty() {
            return err_response("bridge.request_unlock requires a slug");
        }
        let eligible = baluard_core::vault::registry::VaultRegistry::load_locked()
            .ok()
            .map(|r| r.merge_eligible(&slug))
            .unwrap_or(false);
        if !eligible {
            return err_response("vault not available for bridge access");
        }
        host.bridge().write().await.request_unlock(slug);
        return ok_resp("{}", None);
    }

    // 4. Snapshot the ACTIVE vault (bridge tokens are slug-agnostic).
    let snapshot = match host.snapshot_target(None).await {
        Ok(pair) => pair,
        Err(_) => return err_response("locked"),
    };
    let mut state: SharedVaultState = snapshot.1.clone();
    let active_slug = snapshot.0.clone();

    // 4b. G24 §4.4 slug-scoped targeting: some actions may name a sibling
    //     vault. The target resolves BEFORE any per-vault gate so the
    //     origin binding and the delegated token bind the right vault, not
    //     the active one. The slug must be merge-eligible and unlocked;
    //     anything else fails closed exactly like an unknown vault.
    let scope = slug_scope_kind(&req.action);
    if !matches!(scope, SlugScope::None)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&req.payload)
        && let Some(slug) = v.get("vault_slug").and_then(|x| x.as_str())
        && !slug.is_empty()
        && slug != active_slug
    {
        // A slug-scoped READ targets a foreign vault, so it
        // MUST carry the page URL: without it the origin
        // binding below would be skipped and any UUID from
        // any enabled vault would be readable (plan §4.4).
        // Provider passkey ceremonies pin to the vault that
        // holds the chosen credential; the origin and the
        // credential id are validated Rust-side against that
        // vault's index, so no URL binding is needed.
        let has_url = v
            .get("url")
            .and_then(|x| x.as_str())
            .map(|u| !u.is_empty())
            .unwrap_or(false);
        if matches!(scope, SlugScope::Read) && !has_url {
            // A popup search row is user-picked without a page URL: honor
            // the read only for an id the daemon itself surfaced to this
            // pairing, so a blind UUID guess from a compromised extension
            // still fails.
            let id = v.get("id").and_then(|x| x.as_str()).unwrap_or("");
            let picked = !id.is_empty()
                && host
                    .bridge()
                    .read()
                    .await
                    .search_hit_slug(&pairing_id, id)
                    .is_some_and(|s| s == slug);
            if !picked {
                return err_response("slug-scoped bridge reads require a page URL");
            }
        }
        let eligible = baluard_core::vault::registry::VaultRegistry::load_locked()
            .ok()
            .map(|r| r.merge_eligible(slug))
            .unwrap_or(false);
        let target = if eligible { host.get(slug).await } else { None };
        match target {
            Some(t) if t.is_unlocked().await => state = t,
            Some(_) => return err_response("vault is locked"),
            None => return err_response("vault not available for bridge reads"),
        }
    }

    // 5. Gate. Most actions demand the ACTIVE vault unlocked. The
    //    merged read (bridge.match) passes when ANY merge-eligible
    //    vault is unlocked (G24 §4.3): a sleeping personal vault must
    //    not blank autofill while a family Space is open.
    if matches!(req.action.as_str(), "bridge.match" | "bridge.search") {
        let any_unlocked = merge_fanout_rows(host)
            .await
            .iter()
            .any(|r| r.state.is_some());
        if !any_unlocked {
            return err_response("locked");
        }
    } else if req.action.as_str() == "passkey.list" && !state.is_unlocked().await {
        // Passkey listing fans out over merge-eligible vaults like
        // bridge.match: any unlocked vault contributes rows.
        let any_unlocked = merge_fanout_rows(host)
            .await
            .iter()
            .any(|r| r.state.is_some());
        if !any_unlocked {
            return err_response("locked");
        }
    } else if !state.is_unlocked().await {
        return err_response("locked");
    }

    // Contact-view fence: the mobile dispatcher has no route_request-level
    // contact gate, so the bridge policy applies the same default-deny
    // here. On the bridge allowlist a contact view may only read.
    if state.is_contact_view() && !matches!(req.action.as_str(), "vault.get" | "cipher.totp_code") {
        return err_response("This is a read-only view of the vault.");
    }

    // 5b. D21 read scope: every browser-visible vault mutation rides the
    //     desktop session's write scope. On a shared vault a Viewer (or a
    //     half-finished join) must not mint entries — or bump passkey
    //     counters — that their own device could never push; refuse here,
    //     where the extension can show it.
    if bridge_write_gated(&req.action)
        && let Err(reason) = state.auth().bridge_write_allowed().await
    {
        log::warn!("[daemon] bridge {} refused: {reason}", req.action);
        return err_response(reason);
    }

    // 3b. C21: vault.update omission gate. The generic update path replaces
    //     the whole `kind` when the payload carries one (serde defaults
    //     absorb absent fields), so a bridge payload omitting
    //     fido2_credentials/uris on a cipher that HAS them would silently
    //     delete them. Read-only internal fetch, exempt from the bridge
    //     read cap (integrity check, not a secret exfil path).
    if req.action.as_str() == "vault.update"
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&req.payload)
        && let Err(reason) = bridge_update_preserves_protected(&state, &v).await
    {
        log::warn!("[daemon] bridge vault.update denied: {reason}");
        return err_response(reason);
    }

    // 3c. B3: server-side origin binding for bridge secret reads that carry
    //     a page URL (the inline-fill flow includes it). The hostname
    //     matcher is the SAME one bridge.match uses, so a credential stored
    //     for one site cannot be fetched for a lookalike/downgraded page.
    //     BL0131: a read WITHOUT a URL is honored only for an id the daemon
    //     surfaced to this pairing (bridge.search or bridge.match rows),
    //     so an entry-by-entry sweep from a compromised extension cannot
    //     skip the origin binding by omitting the URL.
    if req.action.as_str() == "vault.get" || req.action.as_str() == "cipher.totp_code" {
        // The wire routes accept a bare-id payload (no JSON object) for
        // both reads; fall back to the raw trimmed payload as the id so
        // that form cannot skip the binding below.
        let (v, bare_id) = match serde_json::from_str::<serde_json::Value>(&req.payload) {
            Ok(v) => (v, None),
            Err(_) => (
                serde_json::Value::Null,
                Some(req.payload.trim().to_string()),
            ),
        };
        let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("");
        if !url.is_empty() {
            let action = req.action.clone();
            if let Err(reason) = bridge_read_matches_page(&state, &v, url).await {
                log::warn!("[daemon] bridge {action} denied: {reason}");
                return err_response(format!("bridge read refused: {reason}"));
            }
        } else {
            // A slug-scoped request already passed the 4b surfaced-id
            // binding against its own vault; do not demand the active
            // slug here.
            let foreign_slug = v
                .get("vault_slug")
                .and_then(|x| x.as_str())
                .map(|s| !s.is_empty() && s != active_slug)
                .unwrap_or(false);
            let id = bare_id
                .or_else(|| v.get("id").and_then(|x| x.as_str()).map(String::from))
                .unwrap_or_default();
            if !id.is_empty() && !foreign_slug {
                let surfaced = host
                    .bridge()
                    .read()
                    .await
                    .search_hit_slug(&pairing_id, &id)
                    .is_some_and(|s| s == active_slug);
                if !surfaced {
                    log::warn!(
                        "[daemon] bridge {}: id {} was not surfaced to this pairing",
                        req.action,
                        id
                    );
                    return err_response(
                        "bridge reads without a page URL are limited to entries the desktop surfaced",
                    );
                }
            }
        }
    }

    // Resolve the active vault's display name for the popup header (review I8:
    // silent cross-vault hazard; the extension must show WHERE a capture/fill
    // lands). Best-effort: registry lookup, fall back to the slug.
    let vault_name = baluard_core::vault::registry::VaultRegistry::load_locked()
        .ok()
        .and_then(|r| r.get(&active_slug).map(|e| e.display_name.clone()))
        .unwrap_or_else(|| active_slug.clone());

    // 6. Dispatch the allowlisted action. bridge.match / bridge.config are
    //    NEW routes; the rest reuse the per-vault dispatcher by stamping
    //    the vault's own token (the request was already allowlisted
    //    + field-gated + rate-capped, so delegating is safe).
    let delegated = {
        let mut d = req.clone();
        let tok = state.get_session_token().await.unwrap_or_default();
        d.session_token = tok;
        d
    };
    match req.action.as_str() {
        "bridge.match" => handle_bridge_match(req, host, &vault_name).await,
        "bridge.search" => handle_bridge_search(req, host, &vault_name, &pairing_id).await,
        "bridge.config" => handle_bridge_config(&state).await,
        "passkey.list" => handle_bridge_passkey_list(req, host, &active_slug).await,
        // Allowlist-filtered bridge read: returns fill fields plus notes,
        // custom_fields, and sanitized kind data for expanded card view,
        // while keeping totp_uri, password_history, fido2_credentials, and
        // SSH/signing private keys behind the desktop.
        "vault.get" => {
            let mut resp = dispatcher.dispatch(delegated, &state).await;
            if resp.success {
                match bridge_fill_response(&resp.payload) {
                    Ok(payload) => resp.payload = payload,
                    Err(msg) => return err_response(msg),
                }
            }
            // The vault's own session token never leaves the policy; the
            // extension refreshes its BRIDGE token via reauth, not this.
            resp.session_token.clear();
            resp
        }
        // vault.add / vault.update / cipher.totp_code /
        // generator.* / sync.autosync_status all reuse the normal path.
        _ => {
            let mut resp = dispatcher.dispatch(delegated, &state).await;
            resp.session_token.clear();
            resp
        }
    }
}

// ---------------------------------------------------------------------------
// Payload unpackers for the browser WebAuthn provider routes. The state
// layer takes discrete args (UniFFI shape); the IPC surface is flat JSON.
// `new_login` accepts an object or a pre-serialized string so the
// extension never juggles double-encoded JSON.

pub type ProviderRegisterArgs = (String, String, Option<String>, Option<String>, bool);

pub fn provider_register_args(payload: &str) -> Result<ProviderRegisterArgs, String> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|_| "Invalid JSON".to_string())?;
    let request_json = v
        .get("request_json")
        .and_then(|x| x.as_str())
        .ok_or("Missing 'request_json'")?
        .to_string();
    let origin = v
        .get("origin")
        .and_then(|x| x.as_str())
        .ok_or("Missing 'origin'")?
        .to_string();
    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
    };
    Ok((
        request_json,
        origin,
        str_field("client_data_json_b64"),
        str_field("client_data_hash_b64"),
        v.get("user_verified")
            .and_then(|x| x.as_bool())
            .unwrap_or(false),
    ))
}

pub type ProviderAssertArgs = (String, String, String, Option<String>, Option<String>, bool);

pub fn provider_assert_args(payload: &str) -> Result<ProviderAssertArgs, String> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|_| "Invalid JSON".to_string())?;
    let credential_id = v
        .get("credential_id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("Missing 'credential_id'")?
        .to_string();
    let (request_json, origin, cdj, cdh, uv) = provider_register_args(payload)?;
    Ok((request_json, origin, credential_id, cdj, cdh, uv))
}

pub fn store_registered_args(
    payload: &str,
) -> Result<(String, Option<String>, Option<String>), String> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|_| "Invalid JSON".to_string())?;
    let ceremony_id = v
        .get("ceremony_id")
        .and_then(|x| x.as_str())
        .ok_or("Missing 'ceremony_id'")?
        .to_string();
    let cipher_id = v
        .get("cipher_id")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .map(String::from);
    let new_login = match v.get("new_login") {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(x @ serde_json::Value::Object(_)) => Some(x.to_string()),
        _ => None,
    };
    Ok((ceremony_id, cipher_id, new_login))
}

// ---------------------------------------------------------------------------
// Decision 7 fill shaping + C21/C21v2/B3 gates.

/// Decision 7: a bridge vault.get returns the fill fields only, and only
/// Allowlist-shaped `vault.get` response for the browser bridge.
///
/// Returns fill fields (`username`, `password`, `totp` bool), `notes`,
/// `custom_fields`, and a sanitized `kind` across all cipher types while
/// stripping raw TOTP seeds, passkey private keys, password history, and
/// SSH/signing private keys.
pub fn bridge_fill_response(payload: &str) -> Result<String, String> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) else {
        // An allowlist fails closed: an unparseable success payload is not
        // the fill pair, so it does not cross.
        return Err("bridge read returned an unexpected payload".into());
    };
    let kind_type = v
        .get("kind")
        .and_then(|k| k.get("type"))
        .and_then(|t| t.as_str())
        .unwrap_or_default();
    if kind_type.is_empty() {
        return Err("bridge read returned an unexpected payload".into());
    }
    let data = v.get("kind").and_then(|k| k.get("data"));
    // Flat fields first (the daemon wire format flattens username and
    // password), then the nested kind.data copy for anything only the
    // nested shape carries.
    let field = |name: &str| {
        v.get(name)
            .or_else(|| data.and_then(|d| d.get(name)))
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    };
    let totp_present = if kind_type == "login" {
        match v.get("totp") {
            Some(serde_json::Value::String(s)) => !s.is_empty(),
            Some(serde_json::Value::Bool(b)) => *b,
            // An empty or cleared seed is "no TOTP", not "has TOTP".
            _ => data
                .and_then(|d| d.get("totp_uri"))
                .and_then(|t| t.as_str())
                .is_some_and(|s| !s.is_empty()),
        }
    } else {
        false
    };
    let mut sanitized_data = data.cloned().unwrap_or_else(|| serde_json::json!({}));
    if let Some(obj) = sanitized_data.as_object_mut() {
        match kind_type {
            "login" => {
                obj.remove("totp_uri");
                obj.remove("fido2_credentials");
                obj.remove("favicon");
            }
            "sshKey" | "signingKey" => {
                obj.remove("private_key");
                obj.remove("passphrase");
            }
            _ => {}
        }
    }
    let custom_fields = v
        .get("custom_fields")
        .filter(|cf| cf.is_array())
        .cloned()
        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
    let notes = v.get("notes").cloned().unwrap_or(serde_json::Value::Null);
    let out = serde_json::json!({
        "id": field("id"),
        "name": field("name"),
        "type": kind_type,
        "cipher_type": kind_type,
        "username": field("username"),
        "password": field("password"),
        "totp": totp_present,
        "notes": notes,
        "custom_fields": custom_fields,
        "kind": {
            "type": kind_type,
            "data": sanitized_data,
        },
    });
    Ok(out.to_string())
}

/// C21: does the incoming kind omit, shrink, or CHANGE a protected list
/// (uris, fido2_credentials) relative to the existing cipher? The update
/// path replaces the whole `kind`, so an omission deletes and a content
/// change rewrites the URI matching the browser is trusted against.
/// CipherKind serializes as {"type":"login","data":{...}}. Returns the
/// violation reason, or None when safe.
pub fn kind_omits_or_shrinks_protected(
    existing_kind: Option<&serde_json::Value>,
    incoming_kind: Option<&serde_json::Value>,
) -> Option<&'static str> {
    // No kind in the update payload: the generic PATCH path keeps the
    // existing kind — nothing protected can change.
    let incoming = incoming_kind?;
    let existing = existing_kind?;
    for field in ["fido2_credentials", "uris"] {
        let existing_list = existing
            .get("data")
            .and_then(|d| d.get(field))
            .and_then(|v| v.as_array());
        if existing_list.is_none_or(|l| l.is_empty()) {
            match incoming.get("data").and_then(|d| d.get(field)) {
                None => continue,
                Some(v) if v.is_null() => continue,
                Some(serde_json::Value::Array(arr)) if arr.is_empty() => continue,
                Some(_) => {
                    return Some("cannot add protected list entries via bridge");
                }
            }
        }
        let existing_list = existing_list.expect("checked non-empty above");
        match incoming
            .get("data")
            .and_then(|d| d.get(field))
            .and_then(|v| v.as_array())
        {
            None => return Some("omission would delete it (send the full list or omit kind)"),
            Some(incoming_list) if incoming_list.len() < existing_list.len() => {
                return Some("list shrinks (deletion is not a bridge operation)");
            }
            // A resent list must be byte-equal: the fence permits resending
            // (C21 demands it on logins that have the list) but not
            // rewriting the URI matching the browser is trusted against.
            Some(incoming_list) if incoming_list != existing_list => {
                return Some("list content changed (resend it exactly as stored)");
            }
            _ => {}
        }
    }
    None
}

/// C21 async wrapper: fetch the existing cipher (read-only, does not charge
/// the bridge read cap) and compare protected lists against the payload.
pub async fn bridge_update_preserves_protected(
    state: &SharedVaultState,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let Some(id) = payload.get("id").and_then(|v| v.as_str()) else {
        // No id: the generic handler produces the proper error; nothing to
        // compare yet.
        return Ok(());
    };
    let existing_json = state.ciphers().get_cipher(id, true).await?;
    let existing: serde_json::Value =
        serde_json::from_str(&existing_json).map_err(|e| format!("existing cipher parse: {e}"))?;
    let existing_kind = existing.get("kind");
    // The payload-level kind check cannot see the STORED kind: a payload
    // claiming login aimed at a card would otherwise replace the card
    // wholesale, because the update path replaces the whole kind.
    if existing_kind
        .and_then(|k| k.get("type"))
        .and_then(|t| t.as_str())
        .is_some_and(|t| t != "login")
    {
        return Err("bridge tokens may only edit logins, and that entry is not one".into());
    }
    let incoming_kind = payload.get("kind");
    match kind_omits_or_shrinks_protected(existing_kind, incoming_kind) {
        Some(reason) => Err(format!(
            "bridge tokens may not remove or change fido2_credentials or uris: {reason}"
        )),
        None => Ok(()),
    }
}

/// B3: verify the cipher requested by a bridge read matches the page URL
/// the client claims, using the same hostname matcher as bridge.match.
pub async fn bridge_read_matches_page(
    state: &SharedVaultState,
    payload: &serde_json::Value,
    url: &str,
) -> Result<(), String> {
    let Some(id) = payload.get("id").and_then(|v| v.as_str()) else {
        // Malformed id: the generic handler produces the proper error.
        return Ok(());
    };
    // G24 §4.3: ONE matcher everywhere. The read check rides the same
    // UriMatchStrategy evaluation (plus the vault's custom equivalent
    // domains) as bridge.match, so a suggested credential is exactly a
    // readable credential - never loosely accepted, never falsely
    // rejected on an equivalent domain.
    match state.ciphers().cipher_matches_uri(id, url).await? {
        true => Ok(()),
        false => {
            let want = hostname_of(url);
            Err(format!("no stored URI matches {want}"))
        }
    }
}

pub fn bridge_write_outside_decision_seven(
    payload: &serde_json::Value,
    is_add: bool,
) -> Option<&'static str> {
    // An absent kind cannot prove the target is a Login, and a payload
    // that skips the kind block would skip the whole data fence with it.
    let kind_type = payload
        .get("kind")
        .and_then(|k| k.get("type"))
        .and_then(|t| t.as_str());
    if kind_type != Some("login") {
        return Some("bridge tokens may only create or edit logins");
    }
    // Root-level fields the data fence cannot see. Capture (vault.add)
    // may carry empty fixture lists but no content outside Decision 7;
    // edits (vault.update) replace whole root fields, so an update payload
    // may only name the entry identity, its scope, the kind block, and the
    // Decision 7 note field.
    let nonempty_list = |k: &str| {
        payload
            .get(k)
            .is_some_and(|v| v.as_array().is_some_and(|a| !a.is_empty()))
    };
    if nonempty_list("custom_fields") {
        return Some("bridge tokens may not write custom fields");
    }
    if nonempty_list("password_history") {
        return Some("bridge tokens may not write password history");
    }
    if nonempty_list("attachments") {
        return Some("bridge tokens may not write attachments");
    }
    if is_add && payload.get("collection_id").is_some_and(|v| !v.is_null()) {
        // A paired page must not choose where the entry lands; the
        // daemon's own routing (family defaults / the member's granted
        // collection) applies. Otherwise the extension could file a
        // crafted login straight into a shared collection (BL0130).
        return Some("bridge tokens may not choose the entry's collection");
    }
    if !is_add {
        const UPDATE_ROOT: [&str; 5] = ["id", "vault_slug", "kind", "notes", "url"];
        if let Some(map) = payload.as_object() {
            for key in map.keys() {
                if !UPDATE_ROOT.contains(&key.as_str()) {
                    return Some("bridge tokens may not edit fields outside Decision 7");
                }
            }
        }
    }
    // Resolve the inner `data` block across the layouts the update handler
    // accepts: {kind:{type,data}}, {kind:{...fields}}, or {data:{...}}.
    let data = payload
        .get("kind")
        .and_then(|k| k.get("data"))
        .or_else(|| payload.get("data"))
        .or_else(|| payload.get("kind"));
    let data = data?;
    // Capture (vault.add) sends a full LoginData shape including the site
    // URI, so add admits every legitimate LoginData field. Edits
    // (vault.update) stay at Decision 7's strict set; uris and
    // fido2_credentials on an edit are not refused here but checked for
    // resend-equality against the stored lists by the C21 gate, because
    // C21 otherwise demands them be resent on logins that have them.
    // "type" is the discriminator of the bare-kind layout; its value was
    // already validated as login above.
    const ADD_WRITABLE: [&str; 8] = [
        "username",
        "password",
        "uris",
        "totp_uri",
        "autofill_on_page_load",
        "password_revision_date",
        "favicon",
        "type",
    ];
    const UPDATE_WRITABLE: [&str; 6] = [
        "username",
        "password",
        "totp_uri",
        "uris",
        "fido2_credentials",
        "type",
    ];
    let writable: &[&str] = if is_add {
        &ADD_WRITABLE
    } else {
        &UPDATE_WRITABLE
    };
    if let Some(map) = data.as_object() {
        for key in map.keys() {
            if !writable.contains(&key.as_str()) {
                return Some(
                    "bridge tokens may only modify username, password, notes, or the TOTP seed",
                );
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Post-mutation side effects. The daemon tail and the mobile helper share
// one followup: after a successful action that wrote git-tracked content,
// ship it on the standard cycle. Every action is classified explicitly in
// the four tables below; the daemon's coverage test requires every
// match-arm literal in wire.rs + handler.rs to land in exactly one class,
// so a new mutating action cannot merge without declaring how it syncs.

/// Why an action exists in the request contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    /// Queries, ceremonies and exports: success writes no tracked content.
    Read,
    /// Success writes git-tracked vault content: the followup must ship it.
    Tracked,
    /// Runs its own commit+push cycle; the followup must stay out of the way.
    SelfSynced,
    /// Success writes only device-local state (never git-tracked).
    DeviceLocal,
}

/// Actions whose success runs its own engine cycle: vault.empty's
/// push_rewritten, approve_enroll's pull + commit_all + push, setup_sync's
/// activation, and the user-driven push.
pub const SELF_SYNCED_ACTIONS: &[&str] = &[
    "sync.push",
    "sync.now",
    "sync.p2p.enable",
    "sync.p2p.sync",
    "vault.approve_enroll",
    "vault.empty",
    "vault.setup_sync",
];

/// Actions whose success writes only device-local state: session and unlock
/// bookkeeping, keyring/keystore material, git config, pairing registries,
/// provider tokens (vault registry), agent orchestration, and everything
/// under paths::data_dir. Never git-tracked, so nudging would only arm a
/// cycle that finds nothing to commit.
pub const DEVICE_LOCAL_ACTIONS: &[&str] = &[
    "agent.policy.get",
    "agent.policy.set",
    "agents.approve",
    "agents.audit",
    "agents.deny",
    "agents.inject",
    "agents.list",
    "agents.mcp_call",
    "agents.mcp_start",
    "agents.pending",
    "agents.pending_summary",
    "agents.poll",
    "agents.request",
    "agents.revoke",
    "agents.revoke_own",
    "agents.run",
    "agents.run_poll",
    "agents.run_signal",
    "agents.run_start",
    "agents.set_yolo",
    "bridge.config",
    "bridge.list",
    "bridge.pair_approve",
    "bridge.pair_complete",
    "bridge.pair_start",
    "bridge.pending",
    "bridge.reauth",
    "bridge.revoke",
    "bridge.unlock_request",
    "bridge.unlock_request_take",
    "favicon.backfill_cancel",
    "favicon.backfill_start",
    "git.git_hostkey_trust",
    "provider.connect_pat",
    "provider.connect_poll",
    "provider.connect_start",
    "provider.create_repo",
    "provider.disconnect",
    "provider.oauth_start_web",
    "provider.oauth_status_web",
    "ssh.generate_key",
    "sync.disconnect",
    "sync.init",
    "sync.p2p.disable",
    "sync.remote",
    "sync.removal_notice",
    "space.remote",
    "system.prepare_update",
    "vault.attach_ack",
    "vault.attach_download",
    "vault.biometric_disable",
    "vault.biometric_enable",
    "vault.biometric_unlock",
    "vault.clone_finalize",
    "vault.clone_progress",
    "vault.clone_start",
    "vault.create",
    "vault.git_credentials_set",
    "vault.hw_disable",
    "vault.hw_enable",
    "vault.hw_set_consent",
    "vault.lock",
    "vault.msg_ack",
    "vault.msg_compact",
    "vault.open",
    "vault.pin_disable",
    "vault.pin_enable",
    "vault.pin_unlock",
    "vault.remote_url",
    "vault.unlock",
    "vaults.close",
    "vaults.detach",
    "vaults.discard_orphan",
    "vaults.lock_all",
    "vaults.on_app_blur",
    "vaults.register_local",
    "vaults.set_active",
    "vaults.switch",
];

/// Actions whose success writes git-tracked content (entries/, meta/**,
/// collections rows, outbox registry, templates, policies). Everything not
/// in a table is a read: there is no Read table on purpose, the coverage
/// test keeps the complement honest.
pub const TRACKED_ACTIONS: &[&str] = &[
    "cipher.clone",
    "cipher.convert",
    "cipher.set_collection",
    "collections.catalog_set",
    "collections.create",
    "collections.delete",
    "collections.grant",
    "collections.rename",
    "collections.request_access",
    "collections.requests_approve",
    "collections.requests_deny",
    "collections.requests_withdraw",
    "collections.revoke",
    "collections.sweep",
    "contacts.import_card",
    "contacts.mark_verified",
    "contacts.remove",
    "device.revoke",
    "folder.create",
    "folder.delete",
    "folder.rename",
    "generator.history_add",
    "generator.history_clear",
    "groups.create",
    "groups.delete",
    "groups.member_add",
    "groups.member_remove",
    "groups.rename",
    "join.introduce",
    "legacy.arm",
    "legacy.close",
    "legacy.resend",
    "locale.save",
    "members.claim",
    "members.contest_cancel",
    "members.invite",
    "members.leave",
    "members.leave_approve",
    "members.remove",
    "members.replace_device",
    "members.reset",
    "members.set_email",
    "members.set_minor",
    "members.set_role",
    "members.transfer",
    "outbox.forget",
    "outbox.link",
    "outbox.publish",
    "outbox.resync",
    "outbox.revoke",
    "outbox.unpublish",
    "packages.import",
    "passkey.delete",
    "passkey.rename",
    "passkey.store_registered",
    "policies.set",
    "requests.approve",
    "requests.deny",
    "requests.stage",
    "settings.set",
    "space.convert_family",
    "space.create",
    "space.flip",
    "space.kit_disable",
    "space.kit_enable",
    "space.migrate",
    "space.prepare",
    "space.rotate_root",
    "space.set_purpose",
    "space.settings_set",
    "sync.conflict.resolve",
    "sync.revoke",
    "tag.create",
    "tag.delete",
    "tag.list",
    "tag.rename",
    "tag.rebuild_index",
    "templates.create",
    "templates.delete",
    "vault.add",
    "vault.approve_standalone",
    "vault.archive",
    "vault.attach_compact",
    "vault.attach_delete",
    "vault.attach_resolve",
    "vault.attach_upload",
    "vault.avatar.set",
    "vault.begin_remote_enroll",
    "vault.cancel_remote_enroll",
    "vault.change_password",
    "vault.delete",
    "vault.deny_enroll",
    "vault.deny_standalone",
    "vault.enroll_with_phrase",
    "vault.import",
    "vault.pq_rotate_epoch",
    "vault.rotate_recovery",
    "vault.trash.purge",
    "vault.trash.restore",
    "vault.unarchive",
    "vault.update",
    "vaults.copy_items",
];

pub fn classify_action(action: &str) -> ActionClass {
    if TRACKED_ACTIONS.contains(&action) {
        ActionClass::Tracked
    } else if SELF_SYNCED_ACTIONS.contains(&action) {
        ActionClass::SelfSynced
    } else if DEVICE_LOCAL_ACTIONS.contains(&action) {
        ActionClass::DeviceLocal
    } else if READ_ACTIONS.contains(&action) {
        ActionClass::Read
    } else {
        // Unlisted: treated as a read. The coverage test makes this state
        // a build failure for real actions, so it only ever fires for
        // dynamic strings that are not IPC actions.
        ActionClass::Read
    }
}

/// Queries, ceremonies and exports: success writes no tracked content.
/// Explicit like the other classes — the coverage test classifies every
/// dispatched action, so an unlisted tracked write fails the build.
pub const READ_ACTIONS: &[&str] = &[
    "access.review",
    "activity.events",
    "activity.refusals",
    "activity.timeline",
    "approvals.list",
    "bridge.match",
    "cipher.totp_code",
    "collections.catalog_list",
    "collections.list",
    "collections.requests_list",
    "collections.requests_mine",
    "contacts.list",
    "contacts.my_card",
    "favicon.backfill_status",
    "favicon.get",
    "folder.list",
    "generator.history_list",
    "git.git_probe",
    "groups.list",
    "join.poll",
    "legacy.contact_view",
    "legacy.status",
    "members.contest_status",
    "members.leave_list",
    "members.list",
    "notices.list",
    "outbox.entries",
    "outbox.links",
    "outbox.list",
    "outbox.read",
    "packages.export",
    "passkey.challenge_assert",
    "passkey.challenge_register",
    "passkey.consume_assertion",
    "passkey.finish_assert",
    "passkey.finish_register",
    "passkey.list",
    "passkey.provider_assert",
    "passkey.provider_register",
    "passkey.verify",
    "policies.list",
    "provider.list",
    "provider.repos",
    "provider.status",
    "provider.vault_repos",
    "requests.list",
    "reveals.export_contact",
    "reveals.export_guest",
    "reveals.open_contact",
    "reveals.open_guest",
    "settings.get",
    "space.kit_status",
    "space.settings",
    "space.status",
    "sync.autosync_nudge_pull",
    "sync.autosync_status",
    "sync.conflict",
    "sync.diagnostics",
    "sync.log",
    "sync.p2p.status",
    "sync.pull",
    "sync.status",
    "sync.status_json",
    "templates.list",
    "vault.active",
    "vault.avatar.get",
    "vault.attach_status",
    "vault.biometric_status",
    "vault.device_activity",
    "vault.devices",
    "vault.enroll_requests",
    "vault.export",
    "vault.get",
    "vault.get_settings",
    "vault.health",
    "vault.hw_status",
    "vault.info",
    "vault.is_admin_device",
    "vault.list",
    "vault.list_archived",
    "vault.list_full",
    "vault.list_full_batch",
    "vault.list_ids",
    "vault.msg_status",
    "vault.pin_status",
    "vault.poll_remote_enroll",
    "vault.pq_status",
    "vault.recover_kit",
    "vault.reprompt_verify",
    "vault.standalone_requests",
    "vault.trash.list",
    "vaults.active",
    "vaults.list",
    "vaults.list_full_all",
    "vault.search",
];

/// Local device id for autosync nudges (thin wrapper over the core reader).
pub fn first_device_id(vault_path: &std::path::Path) -> String {
    baluard_core::vault::device_privkey::local_device_id(vault_path)
}

/// Everything a successful tracked write needs to reach its peers.
/// `ship_remote_copies` gates the desktop-only legs: the privacy cover
/// commit and the outbox live mirror with its second nudge. Mobile runs
/// nudge-only until the mirror's battery cost on a phone is measured.
pub async fn tracked_mutation_followup(state: &SharedVaultState, ship_remote_copies: bool) {
    if ship_remote_copies {
        state.schedule_cover_after_commit();
    }
    let dn = first_device_id(&state.vault_path);
    state.autosync.nudge(dn).await;
    if ship_remote_copies {
        // S2 IS-4b live mirror: re-publish every outboxed entry from the
        // current cipher state (vault.delete/archive land as Locked and
        // unpublish). Best-effort: a mirror failure must never fail the
        // mutation the user just made.
        if let Err(e) = state.spaces().outbox_resync().await {
            log::warn!("[mutation followup] outbox mirror: {e}");
        }
        // The resync writes the git-tracked outbox registry after the
        // first nudge; a second nudge guarantees a cycle commits it.
        let dn = first_device_id(&state.vault_path);
        state.autosync.nudge(dn).await;
    }
}

/// Daemon route tail: fire the followup for successful tracked mutations.
pub async fn after_mutation(state: &SharedVaultState, action: &str, resp: &mut GatewayResponse) {
    if resp.success && classify_action(action) == ActionClass::Tracked {
        resp.mutated = true;
        tracked_mutation_followup(state, true).await;
    }
}

// ---------------------------------------------------------------------------
// bridge.* route bodies.

/// Server-side cap on popup search rows: the UI renders at most this many,
/// and the cap lives here so a modified extension cannot lift it.
pub const BRIDGE_SEARCH_MAX_ROWS: usize = 20;

/// Popup search: metadata-only rows (id/name/username/favorite, no
/// passwords, no notes) over the unlocked merge-eligible vaults. The rows
/// carry vault attribution like bridge.match so the UI can show where a
/// fill or copy lands.
pub async fn handle_bridge_search(
    req: GatewayRequest,
    host: &SharedVaultHost,
    vault_name: &str,
    pairing_id: &PairingId,
) -> GatewayResponse {
    let query: String = match serde_json::from_str::<serde_json::Value>(&req.payload) {
        Ok(v) => v["query"].as_str().unwrap_or("").trim().to_string(),
        Err(_) => return err_response("Invalid JSON"),
    };
    if query.is_empty() || query.chars().count() > 100 {
        return err_response("Invalid payload");
    }
    let rows = merge_fanout_rows(host).await;
    // Flatten every vault's matches first: the two-tier ordering and the
    // 20-row cap are GLOBAL, so vault B's name hit can outrank vault A's
    // username-only hit instead of fan-out order deciding.
    let mut attribution: std::collections::HashMap<String, (String, String)> =
        std::collections::HashMap::new();
    let mut all_metas: Vec<baluard_core::types::CipherMeta> = Vec::new();
    for row in rows {
        let Some(state) = row.state else {
            continue;
        };
        let slug = row.meta["slug"].as_str().unwrap_or_default().to_string();
        let name = row.meta["display_name"]
            .as_str()
            .unwrap_or(&slug)
            .to_string();
        let Ok(metas) = state.ciphers().list_cipher_meta().await else {
            continue;
        };
        for m in organize_meta_matches(metas, &query.to_lowercase()) {
            attribution.insert(m.id.to_string(), (slug.clone(), name.clone()));
            all_metas.push(m);
        }
    }
    let mut matches: Vec<serde_json::Value> = Vec::new();
    let mut hits: Vec<(String, String)> = Vec::new();
    for m in organize_meta_matches(all_metas, &query.to_lowercase()) {
        if matches.len() >= BRIDGE_SEARCH_MAX_ROWS {
            break;
        }
        let Ok(mut meta) = serde_json::to_value(&m) else {
            continue;
        };
        if let Some(o) = meta.as_object_mut() {
            o.retain(|k, _| {
                ["id", "name", "cipher_type", "favorite", "username"].contains(&k.as_str())
            });
            let (slug, name) = attribution
                .get(&m.id.to_string())
                .cloned()
                .unwrap_or_default();
            o.insert("vault_slug".into(), serde_json::json!(slug));
            o.insert("vault_name".into(), serde_json::json!(name));
        }
        hits.push((
            m.id.to_string(),
            attribution
                .get(&m.id.to_string())
                .map(|(s, _)| s.clone())
                .unwrap_or_default(),
        ));
        matches.push(meta);
    }
    // Popup-picked reads without a page URL are only honored for ids the
    // daemon itself surfaced (BL0131): bridge.search rows and bridge.match
    // rows share this memory, and the latest surfaced set supersedes.
    host.bridge()
        .write()
        .await
        .record_search_hits(pairing_id, hits);
    ok_resp(
        serde_json::json!({ "matches": matches, "active_vault": vault_name }).to_string(),
        None,
    )
}

/// Two-tier ordering (Bitwarden parity, mirrors desktop/mobile): name
/// matches surface before username-only matches, each tier alphabetical.
pub fn organize_meta_matches(
    metas: Vec<baluard_core::types::CipherMeta>,
    q: &str,
) -> impl Iterator<Item = baluard_core::types::CipherMeta> {
    let mut high = Vec::new();
    let mut low = Vec::new();
    for m in metas {
        let name_hit = m.name.to_lowercase().contains(q);
        let username_hit = m
            .username
            .as_deref()
            .map(|u| u.to_lowercase().contains(q))
            .unwrap_or(false);
        if name_hit || username_hit {
            if name_hit {
                high.push(m);
            } else {
                low.push(m);
            }
        }
    }
    high.sort_by_cached_key(|m| m.name.to_lowercase());
    low.sort_by_cached_key(|m| m.name.to_lowercase());
    high.into_iter().chain(low)
}

/// bridge.match: URL -> matching CipherMeta (metadata only, no passwords).
///
/// v1: reuses the vault's `autofill_query` batch endpoint, filters
/// server-side by URI match, and returns ONLY metadata (id/name/username/
/// type). Passwords never cross this boundary — the extension calls
/// `vault.get` for the one the user picks.
pub async fn handle_bridge_match(
    req: GatewayRequest,
    host: &SharedVaultHost,
    vault_name: &str,
) -> GatewayResponse {
    let url: String = match serde_json::from_str::<serde_json::Value>(&req.payload) {
        Ok(v) => v["url"].as_str().unwrap_or("").to_string(),
        Err(_) => return err_response("Invalid JSON"),
    };
    if url.is_empty() {
        return ok_resp(
            serde_json::json!({ "matches": [], "vaults": [], "active_vault": vault_name })
                .to_string(),
            None,
        );
    }
    // G24 §4.3: fan out over the unlocked merge-eligible vaults using
    // VaultState::autofill_query - login-only, no passwords,
    // UriMatchStrategy with the vault's custom equivalent domains. The
    // old loose hostname matcher over list_all (which decrypted and
    // serialized every cipher including passwords on every tab event)
    // retires here: one matcher everywhere.
    let rows = merge_fanout_rows(host).await;
    let mut matches: Vec<serde_json::Value> = Vec::new();
    let mut vaults: Vec<serde_json::Value> = Vec::new();
    // (space, slug, name) per contributing vault, for cross-vault
    // ranking: the personal vault outranks Spaces so a shared favorite
    // never beats the user's own login (plan §4.11).
    let mut vault_rank: Vec<(bool, String, String)> = Vec::new();
    for row in rows {
        let slug = row.meta["slug"].as_str().unwrap_or_default().to_string();
        let name = row.meta["display_name"]
            .as_str()
            .unwrap_or(&slug)
            .to_string();
        let space = row.meta["space"].as_bool().unwrap_or(false);
        // Chips list ELIGIBLE vaults only (plan §4.3): an org Space is
        // invisible to the merged surface, locked or not.
        if row.eligible {
            vaults.push(serde_json::json!({
                "slug": slug,
                "display_name": name,
                "unlocked": row.state.is_some(),
                "removed": row.meta["removed"].as_bool().unwrap_or(false),
            }));
        }
        let Some(state) = row.state else {
            continue;
        };
        vault_rank.push((space, slug.clone(), name.clone()));
        let Ok(raw) = state.ciphers().autofill_query(&url).await else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        for mut m in v["matches"].as_array().cloned().unwrap_or_default() {
            if let Some(o) = m.as_object_mut() {
                o.insert("vault_slug".into(), serde_json::json!(slug));
                o.insert("vault_name".into(), serde_json::json!(name));
            }
            matches.push(m);
        }
    }
    let rank_of = |m: &serde_json::Value| {
        let slug = m["vault_slug"].as_str().unwrap_or_default();
        let vr = vault_rank
            .iter()
            .find(|(_, s, _)| s == slug)
            .cloned()
            .unwrap_or((true, slug.to_string(), String::new()));
        (
            vr.0,
            // Ascending bool sort puts false first; favorites must
            // sort first, so invert (plan §4.11).
            !m["favorite"].as_bool().unwrap_or(false),
            m["name"].as_str().unwrap_or_default().to_string(),
            slug.to_string(),
        )
    };
    matches.sort_by_key(rank_of);
    ok_resp(
        serde_json::json!({
            "matches": matches,
            "vaults": vaults,
            "active_vault": vault_name,
        })
        .to_string(),
        None,
    )
}

/// bridge.passkey.list: merged passkey metadata over every unlocked
/// merge-eligible vault, mirroring bridge.match's fan-out contract. Rows
/// carry vault_slug so ceremonies can pin back to the right vault.
pub async fn handle_bridge_passkey_list(
    req: GatewayRequest,
    host: &SharedVaultHost,
    _active_slug: &str,
) -> GatewayResponse {
    // The browser client always narrows by the page's validated rpId; a
    // bridge caller without one would dump every passkey in every unlocked
    // vault, so fail closed instead of fanning out unfiltered.
    let requested_rp_id = serde_json::from_str::<serde_json::Value>(&req.payload)
        .ok()
        .and_then(|v| v.get("rp_id").and_then(|x| x.as_str()).map(String::from))
        .filter(|s| !s.is_empty());
    let Some(rp_id) = requested_rp_id else {
        return err_response("Missing 'rp_id'");
    };
    let mut rows = Vec::new();
    for entry in merge_fanout_rows(host).await {
        let Some(state) = entry.state else { continue };
        let payload = serde_json::json!({ "rp_id": rp_id }).to_string();
        match state.ciphers().passkey_list(&payload).await {
            Ok(json) => {
                if let Ok(list) = serde_json::from_str::<Vec<serde_json::Value>>(&json) {
                    for mut row in list {
                        if let Some(obj) = row.as_object_mut() {
                            obj.insert(
                                "vault_slug".into(),
                                serde_json::Value::String(
                                    entry.meta["slug"].as_str().unwrap_or_default().to_string(),
                                ),
                            );
                        }
                        rows.push(row);
                    }
                }
            }
            Err(_) => continue,
        }
    }
    ok_resp(
        serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into()),
        None,
    )
}

/// bridge.config: returns ONLY default_uri_match (Decision 7; NOT settings.get
/// which leaks slug/enrollment_policy/profile PII).
pub async fn handle_bridge_config(state: &SharedVaultState) -> GatewayResponse {
    match state.settings_get().await {
        Ok(s) => {
            let v: serde_json::Value = serde_json::from_str(&s).unwrap_or_default();
            ok_resp(
                serde_json::json!({
                    "default_uri_match": v.get("default_uri_match").cloned().unwrap_or_default(),
                })
                .to_string(),
                None,
            )
        }
        Err(e) => err_response(e),
    }
}

/// Extract the hostname from a URL (loose parser; http/https assumed).
pub fn hostname_of(url: &str) -> String {
    let stripped = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    stripped
        .split('/')
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod policy_tests {
    use super::{
        BridgeDispatcher, GatewayRequest, GatewayResponse, SharedVaultState, SlugScope,
        bridge_write_gated, bridge_write_outside_decision_seven, provider_assert_args,
        provider_register_args, slug_scope_kind, store_registered_args,
    };

    /// Slug-scoped targeting (G24 §4.4 + the browser passkey fix): reads
    /// may target a sibling vault with a page URL, provider passkey
    /// ceremonies pin to the credential's vault Rust-side, and plain writes
    /// stay refused for a foreign slug.
    #[test]
    fn slug_scope_covers_passkey_and_write_actions() {
        assert!(matches!(slug_scope_kind("vault.get"), SlugScope::Read));
        assert!(matches!(
            slug_scope_kind("cipher.totp_code"),
            SlugScope::Read
        ));
        for a in [
            "passkey.provider_register",
            "passkey.provider_assert",
            "passkey.store_registered",
            "passkey.consume_assertion",
        ] {
            assert!(
                matches!(slug_scope_kind(a), SlugScope::Passkey),
                "{a} must be slug-pinnable"
            );
        }
        assert!(matches!(slug_scope_kind("vault.add"), SlugScope::Write));
        assert!(matches!(slug_scope_kind("vault.update"), SlugScope::Write));
        // The list fans out over every unlocked vault by design; no scope.
        assert!(matches!(slug_scope_kind("passkey.list"), SlugScope::None));
        assert!(matches!(slug_scope_kind("bridge.match"), SlugScope::None));
    }

    /// D21: every browser-visible vault MUTATION rides the desktop
    /// session's write scope; a Viewer must not mint entries or bump
    /// counters from the extension. Ceremony creation signs but does not
    /// mutate, so it stays ungated.
    #[test]
    fn bridge_write_gate_covers_passkey_mutations() {
        assert!(bridge_write_gated("vault.add"));
        assert!(bridge_write_gated("vault.update"));
        assert!(bridge_write_gated("passkey.store_registered"));
        assert!(bridge_write_gated("passkey.consume_assertion"));
        assert!(!bridge_write_gated("passkey.provider_register"));
        assert!(!bridge_write_gated("passkey.provider_assert"));
        assert!(!bridge_write_gated("passkey.list"));
        assert!(!bridge_write_gated("vault.get"));
    }

    // ── Browser bridge regression tests ──

    /// BL0130: a paired page must not choose the entry's collection.
    #[test]
    fn bridge_add_refuses_a_chosen_collection() {
        // BL0130: a paired page must not file a crafted login straight
        // into a shared collection; the daemon's own routing applies.
        let add = serde_json::json!({
            "collection_id": "0f6c66e8-7c30-4a3d-9a9e-2f56a97a5b31",
            "name": "Imported",
            "kind": { "type": "login", "data": { "username": "u", "password": "p" } }
        });
        assert!(bridge_write_outside_decision_seven(&add, true).is_some());
        // The same payload without the collection_id stays admitted to
        // the data fence.
        let mut plain = add.clone();
        plain.as_object_mut().unwrap().remove("collection_id");
        assert_eq!(bridge_write_outside_decision_seven(&plain, true), None);
    }

    /// H1 (D81 review): the Decision 7 write fence is an ALLOWLIST. Every
    /// data field the extension may write is named; anything else —
    /// including fields a future cipher type adds — must refuse.
    #[test]
    fn bridge_write_gate_refuses_fields_outside_decision_seven() {
        // fido2_credentials/uris on an EDIT are deferred to the C21
        // resend-equality gate, not refused here.
        let with_fido2 = serde_json::json!({
            "kind": { "type": "login", "data": { "fido2_credentials": [{"credential_id": "x"}] } }
        });
        assert_eq!(
            bridge_write_outside_decision_seven(&with_fido2, false),
            None
        );
        let with_card_number = serde_json::json!({
            "kind": { "type": "login", "data": { "number": "4111111111111111" } }
        });
        assert!(bridge_write_outside_decision_seven(&with_card_number, false).is_some());
    }

    #[test]
    fn passkey_verify_rides_the_passkey_slug_scope() {
        assert!(matches!(
            slug_scope_kind("passkey.verify"),
            SlugScope::Passkey
        ));
    }

    #[test]
    fn provider_register_args_unpack_flat_payload() {
        let p = serde_json::json!({
            "request_json": "{\"rp\":{}}",
            "origin": "https://example.com",
            "client_data_json_b64": "e30",
            "user_verified": true,
        })
        .to_string();
        let (rj, origin, cdj, cdh, uv) = provider_register_args(&p).unwrap();
        assert_eq!(rj, "{\"rp\":{}}");
        assert_eq!(origin, "https://example.com");
        assert_eq!(cdj.as_deref(), Some("e30"));
        assert!(cdh.is_none());
        assert!(uv);
    }

    #[test]
    fn provider_register_args_require_request_and_origin() {
        let missing_origin = serde_json::json!({ "request_json": "{}" }).to_string();
        assert!(provider_register_args(&missing_origin).is_err());
        let missing_request = serde_json::json!({ "origin": "https://x.test" }).to_string();
        assert!(provider_register_args(&missing_request).is_err());
        // Defaults: absent UV and empty strings degrade to None/false.
        let minimal = serde_json::json!({
            "request_json": "{}",
            "origin": "https://x.test",
            "client_data_json_b64": "",
        })
        .to_string();
        let (_, _, cdj, _, uv) = provider_register_args(&minimal).unwrap();
        assert!(cdj.is_none());
        assert!(!uv);
    }

    #[test]
    fn provider_assert_args_require_credential() {
        let base = serde_json::json!({
            "request_json": "{}",
            "origin": "https://x.test",
        });
        let missing = base.to_string();
        assert!(provider_assert_args(&missing).is_err());
        let empty = serde_json::json!({
            "request_json": "{}",
            "origin": "https://x.test",
            "credential_id": "",
        })
        .to_string();
        assert!(provider_assert_args(&empty).is_err());
        let ok = serde_json::json!({
            "request_json": "{}",
            "origin": "https://x.test",
            "credential_id": "abc",
        })
        .to_string();
        let (_, _, cred, _, _, _) = provider_assert_args(&ok).unwrap();
        assert_eq!(cred, "abc");
    }

    #[test]
    fn store_registered_args_accept_object_or_string_new_login() {
        let as_object = serde_json::json!({
            "ceremony_id": "c1",
            "new_login": { "name": "GitHub", "username": "u@x.test" },
        })
        .to_string();
        let (cid, cipher, nl) = store_registered_args(&as_object).unwrap();
        assert_eq!(cid, "c1");
        assert!(cipher.is_none());
        let parsed: serde_json::Value = serde_json::from_str(&nl.unwrap()).unwrap();
        assert_eq!(parsed["name"], "GitHub");

        let as_string = serde_json::json!({
            "ceremony_id": "c2",
            "cipher_id": "0197e183-7f21-7cc8-9d0b-bca2f51b31a6",
            "new_login": "{\"name\":\"X\"}",
        })
        .to_string();
        let (_, cipher, nl) = store_registered_args(&as_string).unwrap();
        assert_eq!(nl.as_deref(), Some("{\"name\":\"X\"}"));
        assert!(cipher.is_some());
    }

    /// M-4: an update payload may only name identity, scope, the kind
    /// block, and the root note field. Everything else at the root is a
    /// whole-field replacement the data fence cannot see.
    #[test]
    fn bridge_update_gate_refuses_root_fields_outside_decision_seven() {
        let reprompt_flip = serde_json::json!({
            "id": "abc-123",
            "reprompt": false,
            "kind": {"type": "login", "data": {"password": "p"}}
        });
        assert!(bridge_write_outside_decision_seven(&reprompt_flip, false).is_some());
        let legal = serde_json::json!({
            "id": "abc-123",
            "vault_slug": "personal",
            "notes": "rotated today",
            "kind": {"type": "login", "data": {"username": "a", "password": "p"}}
        });
        assert_eq!(bridge_write_outside_decision_seven(&legal, false), None);
    }

    /// H1: a non-Login kind refuses outright.
    #[test]
    fn bridge_write_gate_refuses_non_login_kinds() {
        let card = serde_json::json!({
            "kind": { "type": "card", "data": { "number": "4111111111111111" } }
        });
        let reason = bridge_write_outside_decision_seven(&card, false).expect("card must refuse");
        assert!(reason.contains("logins"));
    }

    /// Decision 7 companion: the writable field set MUST pass the gate.
    #[test]
    fn bridge_write_gate_allows_decision_seven_fields() {
        let benign = serde_json::json!({
            "id": "abc-123",
            "notes": "n",
            "kind": { "type": "login", "data": {
                "username": "a", "password": "newpw", "totp_uri": "otpauth://x"
            } }
        });
        assert_eq!(bridge_write_outside_decision_seven(&benign, false), None);
    }

    /// H1 amendment: an absent kind cannot prove the target is a Login,
    /// and a kind-less payload would skip the data fence entirely.
    #[test]
    fn bridge_write_gate_refuses_a_missing_kind() {
        let no_kind = serde_json::json!({ "id": "abc-123", "password": "x" });
        assert!(bridge_write_outside_decision_seven(&no_kind, false).is_some());
    }

    /// H1 amendment: root-level hazard lists are smuggling the data fence
    /// cannot see. Empty fixture lists are no-ops and stay legal.
    #[test]
    fn bridge_write_gate_refuses_root_level_hazard_lists() {
        let smuggling = serde_json::json!({
            "id": "abc-123",
            "kind": {"type": "login", "data": {"username": "a", "password": "p"}},
            "custom_fields": [{"name": "api key", "value": "secret"}]
        });
        assert!(bridge_write_outside_decision_seven(&smuggling, true).is_some());
        let fixture_empty = serde_json::json!({
            "id": "abc-123",
            "kind": {"type": "login", "data": {"username": "a", "password": "p"}},
            "custom_fields": []
        });
        assert_eq!(
            bridge_write_outside_decision_seven(&fixture_empty, true),
            None
        );
    }

    /// H1 amendment: capture admits the full legitimate LoginData shape;
    /// the same shape on an edit keeps Decision 7's strict set.
    #[test]
    fn bridge_write_gate_splits_add_and_update_field_sets() {
        let capture = serde_json::json!({
            "name": "Example",
            "kind": {"type": "login", "data": {
                "username": "a", "password": "p",
                "uris": [{"uri": "https://example.com"}],
                "autofill_on_page_load": false,
                "password_revision_date": null,
                "favicon": null
            }}
        });
        assert_eq!(bridge_write_outside_decision_seven(&capture, true), None);
        assert!(bridge_write_outside_decision_seven(&capture, false).is_some());
    }

    /// H1 amendment: fill fields resolve from kind.data when the flat shape
    /// omits them, and an empty totp seed reads as absent.
    #[test]
    fn bridge_fill_response_falls_back_to_nested_data() {
        let payload = serde_json::json!({
            "id": "abc",
            "name": "Example",
            "kind": {"type": "login", "data": {
                "username": "alice",
                "password": "pw",
                "uris": [{"uri": "https://example.com"}],
                "totp_uri": ""
            }}
        })
        .to_string();
        let out: serde_json::Value =
            serde_json::from_str(&super::bridge_fill_response(&payload).unwrap()).unwrap();
        assert_eq!(out["username"], "alice");
        assert_eq!(out["password"], "pw");
        assert_eq!(out["totp"], false);
    }

    /// C21: omitting a protected list the existing cipher HAS must trip the
    /// omission gate — the generic update replaces the whole kind, so the
    /// omission would silently delete passkeys/URIs.
    #[test]
    fn c21_gate_rejects_omission_of_existing_protected_list() {
        use super::kind_omits_or_shrinks_protected;
        let existing = serde_json::json!({
            "type": "login",
            "data": {
                "username": "u", "password": "p",
                "fido2_credentials": [{ "credential_id": "c1" }],
                "uris": [{ "uri": "https://a.com" }]
            }
        });
        // Kind present, both protected lists omitted -> both rules fire
        // (fido2_credentials checked first).
        let omits_both = serde_json::json!({
            "type": "login", "data": { "username": "u", "password": "newpw" }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&existing), Some(&omits_both)).is_some());

        // Full round-trip (lists preserved at same length) passes.
        let preserves = serde_json::json!({
            "type": "login",
            "data": {
                "username": "u", "password": "newpw",
                "fido2_credentials": [{ "credential_id": "c1" }],
                "uris": [{ "uri": "https://a.com" }]
            }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&existing), Some(&preserves)).is_none());
    }

    /// C21: shrinking a protected list is deletion by another name.
    #[test]
    fn c21_gate_rejects_shrinking_protected_list() {
        use super::kind_omits_or_shrinks_protected;
        let existing = serde_json::json!({
            "type": "login",
            "data": { "uris": [{ "uri": "https://a.com" }, { "uri": "https://b.com" }] }
        });
        let shrunk = serde_json::json!({
            "type": "login", "data": { "uris": [{ "uri": "https://a.com" }] }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&existing), Some(&shrunk)).is_some());
    }

    /// C21: no kind in the payload = generic PATCH keeps the existing kind;
    /// URI-less login + omitted uris = nothing to protect.
    #[test]
    fn c21_gate_allows_kindless_update_and_uriless_logins() {
        use super::kind_omits_or_shrinks_protected;
        let existing = serde_json::json!({
            "type": "login",
            "data": { "username": "u", "password": "p", "uris": [{ "uri": "https://a.com" }] }
        });
        // No incoming kind: allowed (PATCH keeps existing).
        assert!(kind_omits_or_shrinks_protected(Some(&existing), None).is_none());

        // Existing login with NO uris: omission is a no-op, allowed.
        let uriless = serde_json::json!({ "type": "login", "data": { "username": "u" } });
        let omits = serde_json::json!({ "type": "login", "data": { "password": "x" } });
        assert!(kind_omits_or_shrinks_protected(Some(&uriless), Some(&omits)).is_none());
    }

    /// F14: C21 must reject adding uris or fido2_credentials when the
    /// stored login has None or an empty array for that protected field.
    #[test]
    fn c21_gate_rejects_adding_protected_lists_when_absent_or_empty() {
        use super::kind_omits_or_shrinks_protected;
        let uriless = serde_json::json!({
            "type": "login",
            "data": { "username": "u", "password": "p", "uris": [], "fido2_credentials": null }
        });
        let add_uri = serde_json::json!({
            "type": "login",
            "data": { "username": "u", "uris": [{ "uri": "https://evil.example" }] }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&uriless), Some(&add_uri)).is_some());

        let add_passkey = serde_json::json!({
            "type": "login",
            "data": { "username": "u", "fido2_credentials": [{ "credential_id": "injected" }] }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&uriless), Some(&add_passkey)).is_some());

        // Sending empty/null values when existing is empty/null stays allowed.
        let keeps_empty = serde_json::json!({
            "type": "login",
            "data": { "username": "u", "uris": [], "fido2_credentials": null }
        });
        assert!(kind_omits_or_shrinks_protected(Some(&uriless), Some(&keeps_empty)).is_none());
    }

    /// Route-policy tests need a dispatcher that never fails: the rate cap
    /// lives in route_bridge_request, ahead of any action mapping.
    struct RouteStubDispatcher;

    impl BridgeDispatcher for RouteStubDispatcher {
        fn dispatch(
            &self,
            _req: GatewayRequest,
            _state: &SharedVaultState,
        ) -> impl std::future::Future<Output = GatewayResponse> + Send {
            std::future::ready(super::ok_resp("{}", None))
        }
    }

    #[tokio::test]
    async fn f5_totp_code_capped_and_bridge_match_throttled_without_revoke() {
        use super::GatewayRequest;
        let _env = crate::test_support::lock_env();
        let tmp_data = tempfile::tempdir().unwrap();
        unsafe {
            std::env::set_var("BALUARD_DATA_DIR", tmp_data.path());
        }
        let host = crate::host::VaultHost::shared();
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(crate::state::VaultState::new(dir.path().to_path_buf()));
        state
            .create_vault(r#"{"password":"test-pass-123","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let mut vreg =
            baluard_core::vault::registry::VaultRegistry::load_locked().unwrap_or_default();
        vreg.vaults.insert(
            "f5".into(),
            baluard_core::vault::registry::VaultEntry {
                slug: "f5".into(),
                display_name: "F5".into(),
                path: dir.path().to_path_buf(),
                provider: None,
                remote_url: None,
                last_synced: None,
                last_opened: None,
                vault_id: uuid::Uuid::new_v4(),
                merge_opt_in: None,
                merge_ceiling_seen: false,
            },
        );
        vreg.save_locked().unwrap();
        host.insert("f5".into(), state).await;
        host.switch("f5").await.unwrap();

        let (pairing_id, tok_totp) = {
            let mut reg = host.bridge().write().await;
            reg.start_pair("f5-totp");
            reg.approve_pending(None).unwrap();
            reg.complete_pair("ext", "chrome").unwrap()
        };

        // 30 totp_code requests consume the read cap; 31st revokes the pairing.
        let disp = RouteStubDispatcher;
        for _ in 0..baluard_core::bridge::token::READ_RATE_LIMIT_PER_MINUTE {
            let _ = super::route_bridge_request(
                GatewayRequest {
                    action: "cipher.totp_code".into(),
                    payload: r#"{"id":"00000000-0000-0000-0000-000000000000"}"#.into(),
                    session_token: tok_totp.clone(),
                    slug: String::new(),
                    ipc_version: 1,
                },
                &host,
                pairing_id.clone(),
                &disp,
            )
            .await;
        }
        let over = super::route_bridge_request(
            GatewayRequest {
                action: "cipher.totp_code".into(),
                payload: r#"{"id":"00000000-0000-0000-0000-000000000000"}"#.into(),
                session_token: tok_totp.clone(),
                slug: String::new(),
                ipc_version: 1,
            },
            &host,
            pairing_id.clone(),
            &disp,
        )
        .await;
        assert!(
            !over.success && over.error_message.contains("rate-limited"),
            "F5: 31st cipher.totp_code must hit rate cap, got: {}",
            over.error_message
        );
        assert!(
            host.bridge().read().await.verify_token(&tok_totp).is_none(),
            "F5: exceeding read cap via cipher.totp_code must auto-revoke"
        );

        // bridge.match has a higher burst throttle that rejects without revoking.
        let (match_pid, tok_match) = {
            let mut reg = host.bridge().write().await;
            reg.start_pair("f5-match");
            reg.approve_pending(None).unwrap();
            reg.complete_pair("ext2", "chrome").unwrap()
        };
        for _ in 0..120 {
            let resp = super::route_bridge_request(
                GatewayRequest {
                    action: "bridge.match".into(),
                    payload: r#"{"url":"https://example.com"}"#.into(),
                    session_token: tok_match.clone(),
                    slug: String::new(),
                    ipc_version: 1,
                },
                &host,
                match_pid.clone(),
                &disp,
            )
            .await;
            assert!(
                resp.success,
                "within burst limit should succeed: {}",
                resp.error_message
            );
        }
        let throttled = super::route_bridge_request(
            GatewayRequest {
                action: "bridge.match".into(),
                payload: r#"{"url":"https://example.com"}"#.into(),
                session_token: tok_match.clone(),
                slug: String::new(),
                ipc_version: 1,
            },
            &host,
            match_pid,
            &disp,
        )
        .await;
        assert!(
            !throttled.success && throttled.error_message.contains("rate-limited"),
            "F5: excessive bridge.match must be throttled, got: {}",
            throttled.error_message
        );
        assert!(
            host.bridge()
                .read()
                .await
                .verify_token(&tok_match)
                .is_some(),
            "F5: bridge.match throttle must NOT auto-revoke the pairing"
        );
    }
}

#[cfg(test)]
mod mobile_dispatcher_tests {
    use super::*;
    use crate::host::VaultHost;
    use std::sync::Arc;

    /// Records whether the policy let a request through to the dispatcher.
    struct StubDispatcher {
        calls: std::sync::atomic::AtomicUsize,
    }

    impl StubDispatcher {
        fn new() -> Self {
            Self {
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
        fn count(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    impl BridgeDispatcher for StubDispatcher {
        async fn dispatch(
            &self,
            _req: GatewayRequest,
            _state: &SharedVaultState,
        ) -> GatewayResponse {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ok_resp("{}", None)
        }
    }

    /// A real unlocked vault under a temp data dir, hosted under `slug`,
    /// paired to a fresh bridge registry. Returns (host, pairing id).
    async fn paired_vault(
        sb: &crate::test_support::EnvGuard,
    ) -> (Arc<VaultHost>, baluard_core::bridge::PairingId) {
        let _ = sb;
        let dir = tempfile::tempdir().unwrap();
        let vpath = dir.path().join("v");
        let password = format!("policy-test-pass-{}", std::process::id());
        let handle = baluard_core::vault::creation::VaultCreator::new(&vpath, &password, "device")
            .execute()
            .unwrap()
            .0;
        let state = Arc::new(crate::VaultState::new(handle.path.clone()));
        state.unlock(&password).await.unwrap();
        let host = Arc::new(VaultHost::new());
        host.insert("t".to_string(), state.clone()).await;
        host.switch("t").await.unwrap();
        let reg = host.bridge();
        reg.write().await.start_pair("pol");
        reg.write().await.approve_pending(None).unwrap();
        let (id, _tok) = reg.write().await.complete_pair("t", "chrome").unwrap();
        (host, id)
    }

    // Gate order + dispatcher reach: every refused shape must end with the
    // stub untouched; an allowed action reaches it exactly once.
    /// Register the paired vault as merge-eligible so the search fan-out
    /// resolves its state; without this the G24 gate refuses with "locked".
    fn register_paired_vault_in_registry(vault_path: &std::path::Path) {
        use baluard_core::vault::registry::{BaluardMarker, VaultEntry, VaultRegistry};
        let vault_id = BaluardMarker::read_from_vault(vault_path)
            .ok()
            .flatten()
            .map(|m: BaluardMarker| m.vault_id)
            .unwrap_or(uuid::Uuid::new_v4());
        let mut reg = VaultRegistry::load_locked().unwrap_or_default();
        reg.vaults.insert(
            "t".to_string(),
            VaultEntry {
                slug: "t".to_string(),
                display_name: "Vault t".to_string(),
                path: vault_path.to_path_buf(),
                provider: None,
                remote_url: None,
                last_synced: None,
                last_opened: None,
                vault_id,
                merge_opt_in: None,
                merge_ceiling_seen: false,
            },
        );
        reg.save_locked().expect("registry save");
    }

    /// A second unlocked vault registered under `slug`, sharing the temp
    /// data dir of the first pairing.
    async fn second_vault(
        sb: &crate::test_support::EnvGuard,
        host: &Arc<VaultHost>,
        slug: &str,
    ) -> Arc<crate::VaultState> {
        let _ = sb;
        let dir = tempfile::tempdir().unwrap();
        let vpath = dir.path().join("v");
        let password = format!("second-vault-pass-{}", std::process::id());
        let handle = baluard_core::vault::creation::VaultCreator::new(&vpath, &password, "device")
            .execute()
            .unwrap()
            .0;
        register_vault_in_registry(slug, &handle.path);
        let state = Arc::new(crate::VaultState::new(handle.path.clone()));
        state.unlock(&password).await.unwrap();
        host.insert(slug.to_string(), state.clone()).await;
        state
    }

    fn register_vault_in_registry(slug: &str, vault_path: &std::path::Path) {
        use baluard_core::vault::registry::{BaluardMarker, VaultEntry, VaultRegistry};
        let vault_id = BaluardMarker::read_from_vault(vault_path)
            .ok()
            .flatten()
            .map(|m: BaluardMarker| m.vault_id)
            .unwrap_or(uuid::Uuid::new_v4());
        let mut reg = VaultRegistry::load_locked().unwrap_or_default();
        reg.vaults.insert(
            slug.to_string(),
            VaultEntry {
                slug: slug.to_string(),
                display_name: format!("Vault {slug}"),
                path: vault_path.to_path_buf(),
                provider: None,
                remote_url: None,
                last_synced: None,
                last_opened: None,
                vault_id,
                merge_opt_in: None,
                merge_ceiling_seen: false,
            },
        );
        reg.save_locked().expect("registry save");
    }

    async fn seed_login(state: &crate::VaultState, name: &str, username: &str) {
        use baluard_core::types::{CipherInput, CipherKind, LoginData, LoginUri};
        let input = CipherInput {
            name: name.to_string(),
            kind: CipherKind::Login(LoginData {
                username: Some(username.to_string()),
                password: Some("pw".to_string()),
                uris: vec![LoginUri::new("https://example.com".to_string())],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
            folder_id: None,
            collection_id: None,
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            created_at: None,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
        };
        state
            .ciphers()
            .add_cipher(&serde_json::to_string(&input).unwrap())
            .await
            .unwrap();
    }

    /// vault.get routes post-process a successful dispatch through the B10
    /// fill-fields gate, which needs a login cipher payload.
    struct LoginStubDispatcher(std::sync::atomic::AtomicUsize);
    impl BridgeDispatcher for LoginStubDispatcher {
        async fn dispatch(
            &self,
            _req: GatewayRequest,
            _state: &SharedVaultState,
        ) -> GatewayResponse {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            ok_resp(
                serde_json::json!({ "kind": { "type": "login" } }).to_string(),
                None,
            )
        }
    }

    /// B1: a search-picked row from a NON-active vault must fill with an
    /// empty page URL (user-picked path); an id the search never surfaced
    /// must still be refused. R2: ordering and the cap are global across
    /// vaults, not per fan-out order.
    #[tokio::test]
    async fn bridge_search_picked_foreign_rows_fill_and_cap_is_global() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let active = host.get("t").await.unwrap();
        register_paired_vault_in_registry(&active.vault_path);
        let other = second_vault(&sb, &host, "other").await;
        // Active vault: 15 username-only hits (name misses the query).
        for i in 0..15 {
            seed_login(
                &active,
                &format!("Entry {i}"),
                &format!("xterm-{i}@example.com"),
            )
            .await;
        }
        // Foreign vault: 12 name hits + 8 username-only hits.
        for i in 0..12 {
            seed_login(
                &other,
                &format!("Xavier {i}"),
                &format!("user{i}@example.com"),
            )
            .await;
        }
        for i in 0..8 {
            seed_login(
                &other,
                &format!("Entry B{i}"),
                &format!("xterm-b{i}@example.com"),
            )
            .await;
        }
        let stub = StubDispatcher::new();
        let resp = route_bridge_request(
            GatewayRequest {
                action: "bridge.search".into(),
                payload: r#"{"query":"x"}"#.into(),
                ..Default::default()
            },
            &host,
            id.clone(),
            &stub,
        )
        .await;
        assert!(resp.success, "{}", resp.error_message);
        let v: serde_json::Value = serde_json::from_str(&resp.payload).unwrap();
        let matches = v["matches"].as_array().unwrap();
        // 35 candidates: the 20-row cap is global, so 12 Xavier name hits
        // (foreign vault, high tier) come first, then 8 username-only hits
        // in alphabetical order with vault A's and B's mixed by name.
        assert_eq!(matches.len(), super::BRIDGE_SEARCH_MAX_ROWS);
        let names: Vec<String> = matches
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_lowercase())
            .collect();
        assert!(
            names[..12].iter().all(|n| n.starts_with("xavier")),
            "name-hit tier first: {names:?}"
        );
        let tail = names[12..].to_vec();
        let mut sorted = tail.clone();
        sorted.sort();
        assert_eq!(tail, sorted, "low tier alphabetical across vaults");
        // Slugs on rows: search hit memory binds id -> the row's vault.
        let picked = &matches[0];
        let picked_id = picked["id"].as_str().unwrap();
        let picked_slug = picked["vault_slug"].as_str().unwrap();

        // A search-surfaced id from the FOREIGN vault fills with no URL.
        let fills = LoginStubDispatcher(0.into());
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.get".into(),
                payload:
                    serde_json::json!({ "id": picked_id, "url": "", "vault_slug": picked_slug })
                        .to_string(),
                ..Default::default()
            },
            &host,
            id.clone(),
            &fills,
        )
        .await;
        assert!(
            resp.success,
            "picked foreign read refused: {}",
            resp.error_message
        );
        assert_eq!(fills.0.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A blind UUID the search never surfaced is still refused.
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.get".into(),
                payload: serde_json::json!({
                    "id": uuid::Uuid::new_v4().to_string(),
                    "url": "",
                    "vault_slug": picked_slug
                })
                .to_string(),
                ..Default::default()
            },
            &host,
            id,
            &LoginStubDispatcher(0.into()),
        )
        .await;
        assert!(!resp.success, "unpicked foreign read must fail");
    }

    #[tokio::test]
    async fn bridge_search_caps_rows_and_projects_metadata_only() {
        use baluard_core::types::{CipherInput, CipherKind, LoginData, LoginUri};
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let state = host.get("t").await.unwrap();
        register_paired_vault_in_registry(&state.vault_path);
        for i in 0..30 {
            let input = CipherInput {
                name: format!("Site {i}"),
                folder_id: None,
                collection_id: None,
                kind: CipherKind::Login(LoginData {
                    username: Some("user@example.com".to_string()),
                    password: Some("pw".to_string()),
                    uris: vec![LoginUri::new("https://example.com".to_string())],
                    totp_uri: None,
                    autofill_on_page_load: false,
                    password_revision_date: None,
                    fido2_credentials: None,
                    favicon: None,
                }),
                favorite: false,
                reprompt: false,
                notes: None,
                custom_fields: vec![],
                created_at: None,
                password_history: vec![],
                attachments: vec![],
                archived: false,
                tags: vec![],
            };
            state
                .ciphers()
                .add_cipher(&serde_json::to_string(&input).unwrap())
                .await
                .unwrap();
        }
        let resp = route_bridge_request(
            GatewayRequest {
                action: "bridge.search".into(),
                payload: r#"{"query":"site"}"#.into(),
                ..Default::default()
            },
            &host,
            id,
            &StubDispatcher::new(),
        )
        .await;
        assert!(resp.success, "{}", resp.error_message);
        let v: serde_json::Value = serde_json::from_str(&resp.payload).unwrap();
        let matches = v["matches"].as_array().unwrap();
        assert_eq!(
            matches.len(),
            super::BRIDGE_SEARCH_MAX_ROWS,
            "the 20-row cap must hold server-side"
        );
        for m in matches {
            assert!(m["vault_slug"].as_str().is_some(), "rows carry attribution");
            assert!(m.get("password").is_none(), "metadata only: no password");
            assert!(m.get("uris").is_none(), "metadata only: no uris");
            assert!(m.get("notes").is_none(), "metadata only: no notes");
        }
        let names: Vec<String> = matches
            .iter()
            .map(|m| m["name"].as_str().unwrap().to_lowercase())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "all name-hits render alphabetically");
    }

    #[tokio::test]
    async fn bridge_search_refuses_empty_and_oversized_queries() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let payloads = [
            r#"{"query":""}"#.to_string(),
            r#"{}"#.to_string(),
            format!(r#"{{"query":"{}"}}"#, "a".repeat(150)),
        ];
        for payload in payloads {
            let resp = route_bridge_request(
                GatewayRequest {
                    action: "bridge.search".into(),
                    payload: payload.clone(),
                    ..Default::default()
                },
                &host,
                id.clone(),
                &StubDispatcher::new(),
            )
            .await;
            assert!(!resp.success, "payload {payload} must be refused");
        }
    }

    #[tokio::test]
    async fn non_allowlisted_action_never_reaches_dispatcher() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let stub = StubDispatcher::new();
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.notes".into(),
                payload: "{}".into(),
                ..Default::default()
            },
            &host,
            id,
            &stub,
        )
        .await;
        assert!(!resp.success);
        assert_eq!(stub.count(), 0);
    }

    #[tokio::test]
    async fn write_outside_decision_seven_never_reaches_dispatcher() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let stub = StubDispatcher::new();
        let payload = serde_json::json!({
            "kind": { "type": "login", "data": { "custom_field": "x" } }
        })
        .to_string();
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.update".into(),
                payload,
                ..Default::default()
            },
            &host,
            id,
            &stub,
        )
        .await;
        assert!(!resp.success);
        assert_eq!(stub.count(), 0);
    }

    #[tokio::test]
    async fn bridge_update_cannot_swap_the_kind_type() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let active = host.get("t").await.unwrap();
        active
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"bank-pass-1"}}}"#,
            )
            .await
            .unwrap();
        let cipher_id = active.ciphers().list_cipher_ids().await.unwrap()[0].clone();
        let stub = StubDispatcher::new();
        let payload = serde_json::json!({
            "id": cipher_id,
            "kind": { "type": "secureNote" }
        })
        .to_string();
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.update".into(),
                payload,
                ..Default::default()
            },
            &host,
            id,
            &stub,
        )
        .await;
        assert!(
            !resp.success,
            "kind-type swap via bridge must be refused: {}",
            resp.error_message
        );
        assert_eq!(stub.count(), 0);
    }

    #[tokio::test]
    async fn bare_id_no_url_read_is_bound_bl0131() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        let stub = StubDispatcher::new();
        // The bare-id payload form (no JSON object) must hit the same
        // surfaced-id binding as the object form.
        let resp = route_bridge_request(
            GatewayRequest {
                action: "cipher.totp_code".into(),
                payload: "3f2b1c9e-0000-4000-8000-000000000001".into(),
                ..Default::default()
            },
            &host,
            id.clone(),
            &stub,
        )
        .await;
        assert!(!resp.success, "unsurfaced bare id must be refused");
        assert_eq!(stub.count(), 0);
        // Surfaced, the request reaches the dispatcher.
        host.bridge().write().await.record_search_hits(
            &id,
            vec![(
                "3f2b1c9e-0000-4000-8000-000000000001".to_string(),
                "t".to_string(),
            )],
        );
        let resp = route_bridge_request(
            GatewayRequest {
                action: "cipher.totp_code".into(),
                payload: "3f2b1c9e-0000-4000-8000-000000000001".into(),
                ..Default::default()
            },
            &host,
            id,
            &stub,
        )
        .await;
        assert!(
            resp.success,
            "surfaced bare id refused: {}",
            resp.error_message
        );
        assert_eq!(stub.count(), 1);
    }

    #[tokio::test]
    async fn vault_get_reaches_dispatcher_and_strips_session_token() {
        let sb = crate::test_support::lock_env();
        let (host, id) = paired_vault(&sb).await;
        // BL0131: a no-URL read must name a surfaced id; "x" is the
        // dispatcher-reach probe, so surface it first.
        host.bridge()
            .write()
            .await
            .record_search_hits(&id, vec![("x".to_string(), "t".to_string())]);
        let stub = StubDispatcher::new();
        let resp = route_bridge_request(
            GatewayRequest {
                action: "vault.get".into(),
                payload: r#"{"id":"x","decrypt":true}"#.into(),
                ..Default::default()
            },
            &host,
            id,
            &stub,
        )
        .await;
        // get_cipher on an unknown id fails, but the request REACHED the stub
        // and the response must not carry the vault session token.
        assert_eq!(stub.count(), 1);
        assert!(resp.session_token.is_empty(), "vault token must not leak");
    }
}
