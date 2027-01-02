//! Ciphers domain handle: CRUD, search/autofill, folders, tags, passkeys, import/export.

use baluard_core::crypto::webauthn::CeremonyState;
use baluard_core::vault::handle::{CipherRead, VaultHandle};
use baluard_core::wire::cipher_to_json;
use base64::Engine;
use zeroize::{Zeroize, Zeroizing};

use crate::state::{VaultState, app_match_context};

type MetaLists = (
    Vec<baluard_core::vault::manifest::Folder>,
    Vec<String>,
    Vec<serde_json::Value>,
    Vec<serde_json::Value>,
);

#[derive(Clone, Copy)]
pub struct CiphersHandle<'a>(pub(crate) &'a VaultState);

/// Strip secret fields from a reprompt-protected cipher JSON object when
/// the daemon-side `reprompt_verify` window is not active.
fn redact_reprompt_json(mut json: serde_json::Value) -> serde_json::Value {
    if let Some(obj) = json.as_object_mut() {
        obj.insert("reprompt_locked".into(), serde_json::Value::Bool(true));
        obj.insert("notes".into(), serde_json::Value::Null);
        obj.insert("custom_fields".into(), serde_json::json!([]));
        obj.insert("password_history".into(), serde_json::json!([]));
        if let Some(kind) = obj.get_mut("kind").and_then(|k| k.as_object_mut()) {
            let kind_type = kind
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            if let Some(data) = kind.get_mut("data").and_then(|d| d.as_object_mut()) {
                match kind_type.as_str() {
                    "login" => {
                        data.remove("password");
                        data.remove("totp_uri");
                        data.remove("fido2_credentials");
                    }
                    "card" => {
                        data.remove("number");
                        data.remove("code");
                        data.remove("exp_month");
                        data.remove("exp_year");
                    }
                    "identity" => {
                        for k in [
                            "ssn",
                            "passport_number",
                            "license_number",
                            "phone",
                            "email",
                            "address1",
                            "address2",
                            "address3",
                        ] {
                            data.remove(k);
                        }
                    }
                    "secure_note" => {
                        data.clear();
                    }
                    "bank" => {
                        for k in ["account_number", "routing_number", "iban", "swift", "pin"] {
                            data.remove(k);
                        }
                    }
                    "crypto" => {
                        for k in ["seed_phrase", "private_key", "passphrase"] {
                            data.remove(k);
                        }
                    }
                    "passkey" => {
                        data.remove("private_key");
                        data.remove("prf_key");
                    }
                    _ => {
                        data.clear();
                    }
                }
            }
        }
    }
    json
}

impl<'a> CiphersHandle<'a> {
    /// List all cipher IDs (works locked or unlocked).
    #[allow(dead_code)]
    pub async fn list_cipher_ids(&self) -> Result<Vec<String>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        let ids = handle
            .ciphers()
            .list_cipher_ids()
            .map_err(|e| format!("{e}"))?;
        Ok(ids.iter().map(|id| id.to_string()).collect())
    }

    /// List cipher metadata (requires unlocked vault).
    pub async fn list_cipher_meta(&self) -> Result<Vec<baluard_core::types::CipherMeta>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| format!("{e}"))
    }

    /// Batch-fetch all decrypted ciphers, folders, trash, and archived items.
    /// Returns a single JSON blob to eliminate N+1 IPC round-trips from the frontend.
    pub async fn list_all(&self) -> Result<String, String> {
        let result = self.full_envelope().await?;
        serde_json::to_string(&result).map_err(|e| format!("Serialization: {e}"))
    }

    /// Snapshot entry-list walk, page zero: the sorted cipher id list plus
    /// folder/tag/trash/archive meta lists in ONE atomic call. The client
    /// then fetches envelope chunks for explicit ids via
    /// `vault.list_full_batch`. Offset pagination over the live list used
    /// to skip entries whenever the unlock-time sync pull reordered the
    /// index between page calls; an id snapshot cannot skew.
    pub async fn list_ids_envelope(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }

        let (mut metas, unreadable) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .map_err(|e| format!("{e}"))?;
        metas.sort_unstable_by_key(|m| m.id);
        let ids: Vec<String> = metas.iter().map(|m| m.id.to_string()).collect();
        let (folders, tags, trash, archived) = Self::meta_lists(handle)?;

        let env = serde_json::json!({
            "ids": ids,
            "total": metas.len(),
            "unreadable": unreadable,
            "folders": folders,
            "trash": trash,
            "archived": archived,
            "tags": tags,
        });
        serde_json::to_string(&env).map_err(|e| format!("Serialization: {e}"))
    }

    /// Snapshot entry-list walk, envelope chunks: decrypted payloads for
    /// exactly the requested ids. Ids the meta scan or decryption cannot
    /// resolve are counted in `missing` so the client can reconcile.
    pub async fn list_full_batch(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Bad payload: {e}"))?;
        let mut ids = Vec::with_capacity(req["ids"].as_array().map_or(0, |a| a.len()));
        for v in req["ids"].as_array().into_iter().flatten() {
            let s = v.as_str().ok_or("ids must be an array of uuid strings")?;
            ids.push(uuid::Uuid::parse_str(s).map_err(|e| format!("Bad id {s}: {e}"))?);
        }

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }

        let (metas, _) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .map_err(|e| format!("{e}"))?;
        let by_id: std::collections::HashMap<_, _> = metas.iter().map(|m| (m.id, m)).collect();

        let reprompt_ok = self.0.reprompt_fresh();
        let mut ciphers = Vec::with_capacity(ids.len());
        let mut missing = 0usize;
        for id in ids {
            let Some(meta) = by_id.get(&id) else {
                missing += 1;
                continue;
            };
            match handle.ciphers().get_cipher(id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    let mut json = cipher_to_json(c);
                    if c.reprompt && !reprompt_ok {
                        json = redact_reprompt_json(json);
                    }
                    json["_meta"] = serde_json::json!({
                        "id": meta.id.to_string(),
                        "name": meta.name,
                        "cipher_type": meta.cipher_type,
                        "favorite": meta.favorite,
                        "username": meta.username,
                        "collection_id": meta.collection_id,
                    });
                    ciphers.push(json);
                }
                _ => {
                    missing += 1;
                }
            }
        }
        serde_json::to_string(&serde_json::json!({ "ciphers": ciphers, "missing": missing }))
            .map_err(|e| format!("Serialization: {e}"))
    }

    /// The `vault.list_full` payload as a structured Value. Shared by the
    /// single-vault route and the merged multi-vault `vaults.list_full_all`
    /// host route (S2-5).
    pub async fn full_envelope(&self) -> Result<serde_json::Value, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }

        // Main ciphers (excludes archived). The unreadable count covers
        // entries this build cannot decrypt (newer kind, foreign epoch,
        // damage) so the UI can tell the user to update instead of
        // silently hiding them.
        let (metas, unreadable) = handle
            .ciphers()
            .list_cipher_meta_full_with_skipped()
            .map_err(|e| format!("{e}"))?;
        let reprompt_ok = self.0.reprompt_fresh();
        let mut ciphers = Vec::with_capacity(metas.len());
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    let mut json = cipher_to_json(c);
                    if c.reprompt && !reprompt_ok {
                        json = redact_reprompt_json(json);
                    }
                    json["_meta"] = serde_json::json!({
                        "id": meta.id.to_string(),
                        "name": meta.name,
                        "cipher_type": meta.cipher_type,
                        "favorite": meta.favorite,
                        "username": meta.username,
                        "collection_id": meta.collection_id,
                    });
                    ciphers.push(json);
                }
                _ => continue,
            }
        }

        let (folders, tags, trash, archived) = Self::meta_lists(handle)?;

        Ok(serde_json::json!({
            "ciphers": ciphers,
            "folders": folders,
            "trash": trash,
            "archived": archived,
            "tags": tags,
            "unreadable": unreadable,
        }))
    }

    /// Folder/tag/trash/archive display lists shared by `full_envelope` and
    /// `list_ids_envelope`.
    fn meta_lists(handle: &VaultHandle) -> Result<MetaLists, String> {
        let folders = handle
            .ciphers()
            .list_folders()
            .map_err(|e| format!("{e}"))?;

        let mut trash = Vec::new();
        let mut archived = Vec::new();
        let trash_entries = handle
            .ciphers()
            .list_trash_entries()
            .map_err(|e| format!("{e}"))?;
        trash.reserve(trash_entries.len());
        for (id, collection_id) in &trash_entries {
            match handle.ciphers().get_cipher(*id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    let mut json = cipher_to_json(c);
                    let username = match &c.kind {
                        baluard_core::types::CipherKind::Login(data) => data.username.clone(),
                        _ => None,
                    };
                    json["_meta"] = serde_json::json!({
                        "id": id.to_string(),
                        "name": c.name,
                        "cipher_type": c.kind.cipher_type(),
                        "favorite": c.favorite,
                        "username": username,
                        "collection_id": collection_id,
                    });
                    trash.push(json);
                }
                _ => continue,
            }
        }

        let archived_metas = handle
            .ciphers()
            .list_archived_meta()
            .map_err(|e| format!("{e}"))?;
        archived.reserve(archived_metas.len());
        for meta in &archived_metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    let mut json = cipher_to_json(c);
                    json["_meta"] = serde_json::json!({
                        "id": meta.id.to_string(),
                        "name": meta.name,
                        "cipher_type": meta.cipher_type,
                        "favorite": meta.favorite,
                        "username": meta.username,
                        "collection_id": meta.collection_id,
                    });
                    archived.push(json);
                }
                _ => continue,
            }
        }

        // Rebuild tag index from decrypted cipher data
        let _ = handle.ciphers().rebuild_tag_index();
        let tags = handle.ciphers().list_tags().unwrap_or_default();

        Ok((folders, tags, trash, archived))
    }

    /// Autofill credential query (Phase 6, plan D1/D2/D4).
    ///
    /// Decrypts LOGIN ciphers only (never trash, never archived), matches
    /// each stored URI against `target` using that URI's own strategy, and
    /// returns a JSON object `{matches: [...], app_suggestions: [...]}`
    /// ranked favorites-first then by name. Passwords and TOTP seeds NEVER
    /// appear in the output; the caller fetches the chosen cipher separately.
    ///
    /// `app_suggestions` carries the path-B app-to-web flow: for
    /// `androidapp://` targets with `suggest_app_logins` enabled, web-saved
    /// logins whose registrable domain equals a package-derived candidate
    /// surface here (untrusted) or flow straight into `matches` (trusted
    /// pairs). Rejected pairs never surface.
    pub async fn autofill_query(&self, target: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let settings = handle.get_settings().ok();
        // User-defined equivalent domain groups (Bitwarden parity): loaded
        // from vault settings, consulted by the Domain strategy in addition
        // to the bundled global list.
        let custom_groups: Vec<Vec<String>> = settings
            .as_ref()
            .and_then(|s| s.custom_equivalent_domains.clone())
            .unwrap_or_default();
        let app_ctx = app_match_context(settings.as_ref(), target);

        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| format!("{e}"))?;
        let mut matched: Vec<serde_json::Value> = Vec::new();
        // (entry json, web registrable domains) for suggestion assembly.
        let mut web_entries: Vec<(serde_json::Value, Vec<String>)> = Vec::new();
        let reprompt_ok = self.0.reprompt_fresh();
        for meta in &metas {
            if meta.cipher_type != baluard_core::types::CipherType::Login {
                continue;
            }
            let decrypted = match handle.ciphers().get_cipher(meta.id) {
                Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => c,
                _ => continue,
            };
            if decrypted.reprompt && !reprompt_ok {
                continue;
            }
            let baluard_core::types::CipherKind::Login(login) = &decrypted.kind else {
                continue;
            };
            let hit = login.uris.iter().any(|lu| {
                lu.match_strategy
                    .matches_with(&lu.uri, target, &custom_groups)
            });
            let web_regs: Vec<String> = login
                .uris
                .iter()
                .filter_map(|lu| baluard_core::types::web_uri_registrable(&lu.uri))
                .collect();
            // Trusted pair (path B): a web entry whose registrable domain
            // was trusted for this package fills like a direct match.
            let trusted_hit = web_regs
                .iter()
                .any(|r| app_ctx.as_ref().is_some_and(|c| c.trusted.contains(r)));
            let entry = serde_json::json!({
                "id": meta.id.to_string(),
                "name": meta.name,
                "username": meta.username,
                "favorite": meta.favorite,
                // Presence flag only — the seed never leaves the vault. The
                // period rides the row too: TOTP windows are epoch-aligned,
                // so the popup renders the ring from now mod period and no
                // code is ever fetched for display. 0 = none or unparseable.
                "totp": login.totp_uri.as_deref().is_some_and(|t| !t.is_empty()),
                "totp_period": login
                    .totp_uri
                    .as_deref()
                    .and_then(|s| baluard_core::crypto::totp::parse_totp(s).ok())
                    .map(|p| p.period)
                    .unwrap_or(0),
            });
            if hit || trusted_hit {
                matched.push(entry);
            } else if !web_regs.is_empty() {
                web_entries.push((entry, web_regs));
            }
        }
        matched.sort_by(|a, b| {
            let fav = |v: &serde_json::Value| v["favorite"].as_bool().unwrap_or(false);
            fav(b).cmp(&fav(a)).then_with(|| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["name"].as_str().unwrap_or(""))
            })
        });
        let matched_ids: Vec<&str> = matched.iter().filter_map(|v| v["id"].as_str()).collect();
        let app_suggestions: Vec<serde_json::Value> = match &app_ctx {
            Some(ctx) => ctx
                .candidates
                .iter()
                .filter(|c| !ctx.trusted.contains(c) && !ctx.rejected.contains(c))
                .filter_map(|c| {
                    let m: Vec<&serde_json::Value> = web_entries
                        .iter()
                        .filter(|(_, regs)| regs.iter().any(|r| r == c))
                        .map(|(j, _)| j)
                        .filter(|j| !matched_ids.contains(&j["id"].as_str().unwrap_or("")))
                        .collect();
                    (!m.is_empty()).then(|| serde_json::json!({"domain": c, "matches": m}))
                })
                .collect(),
            None => Vec::new(),
        };
        serde_json::to_string(
            &serde_json::json!({"matches": matched, "app_suggestions": app_suggestions}),
        )
        .map_err(|e| format!("serialization: {e}"))
    }

    /// G24 (ADR 0098 §4.3): the fill-time origin check rides
    /// the SAME matcher as bridge.match - UriMatchStrategy over the
    /// cipher's URIs plus the vault's custom equivalent domains - so a
    /// credential suggested for a page is exactly the credential
    /// readable for it. Returns false for non-login and URI-less
    /// ciphers (the route layer decides the URI-less policy).
    pub async fn cipher_matches_uri(&self, id_str: &str, url: &str) -> Result<bool, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let cid = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        let cipher = handle
            .ciphers()
            .get_cipher(cid)
            .map_err(|e| format!("{e}"))?;
        let c = match cipher {
            baluard_core::vault::handle::CipherRead::Decrypted(c) => *c,
            baluard_core::vault::handle::CipherRead::Locked(_) => {
                return Err("Cipher is locked".into());
            }
        };
        let settings = handle.get_settings().ok();
        let custom_groups: Vec<Vec<String>> = settings
            .as_ref()
            .and_then(|s| s.custom_equivalent_domains.clone())
            .unwrap_or_default();
        let baluard_core::types::CipherKind::Login(login) = &c.kind else {
            return Ok(false);
        };
        Ok(login
            .uris
            .iter()
            .any(|lu| lu.match_strategy.matches_with(&lu.uri, url, &custom_groups)))
    }

    /// Record a user trust decision for a (package, registrable domain)
    /// pairing (path B app-to-web matching). [trust] true records trust
    /// (the pair's web entries fill in that app); false records rejection
    /// (the picker never suggests the pairing again). A later decision for
    /// the same pair overrides the earlier one. The domain folds through
    /// the PSL before storage, so lookalike hosts cannot smuggle in.
    pub async fn autofill_app_trust_set(
        &self,
        package: &str,
        domain: &str,
        trust: bool,
    ) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let package = package.trim().to_ascii_lowercase();
        // Lands in settings.enc and trust decisions key on it: bound the
        // size and keep it a plausible package name.
        if package.is_empty()
            || package.len() > 256
            || !package
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_')
        {
            return Err("invalid package name".into());
        }
        if package.is_empty() || package.contains("://") || package.contains('/') {
            return Err("Invalid package name".into());
        }
        let domain = baluard_core::types::web_uri_registrable(domain).ok_or("Invalid domain")?;
        let mut settings = handle.get_settings().map_err(|e| format!("{e}"))?;
        let pair = baluard_core::vault::manifest::AppDomainTrust {
            package: package.clone(),
            domain: domain.clone(),
        };
        let (add, remove) = if trust {
            (
                &mut settings.trusted_app_packages,
                &mut settings.rejected_app_packages,
            )
        } else {
            (
                &mut settings.rejected_app_packages,
                &mut settings.trusted_app_packages,
            )
        };
        let list = add.get_or_insert_with(Vec::new);
        list.retain(|p| p.package != package || p.domain != domain);
        list.push(pair);
        if let Some(rm) = remove.as_mut() {
            rm.retain(|p| p.package != package || p.domain != domain);
        }
        // Read-modify-write against a possibly-open main process (last-
        // write-wins file): the window is one settings field, written
        // only on an explicit user tap. Accepted risk.
        handle
            .save_settings(&settings)
            .map_err(|e| format!("{e}"))?;
        // meta/** commits are admin-only: nudging a member's cycle would
        // revert this very write from HEAD within seconds. A member's
        // trust decision stays best-effort local only (a later cycle or a
        // pull carrying settings.enc reverts it; pre-existing limitation
        // of storing trust in the shared settings blob).
        if VaultState::is_managing_device(&self.0.vault_path, handle.device_id).await {
            self.0.autosync.nudge(handle.device_id.to_string()).await;
        }
        Ok(())
    }

    /// Get a cipher by ID. Requires vault to be unlocked for decryption.
    pub async fn get_cipher(&self, id_str: &str, decrypt: bool) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;

        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;

        let result = handle
            .ciphers()
            .get_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;

        match result {
            baluard_core::vault::handle::CipherRead::Decrypted(c) => {
                let mut json = cipher_to_json(&c);
                if c.reprompt && !self.0.reprompt_fresh() {
                    json = redact_reprompt_json(json);
                }
                Ok(json.to_string())
            }
            baluard_core::vault::handle::CipherRead::Locked(info) => {
                if decrypt {
                    Err("Vault is locked. Unlock first.".to_string())
                } else {
                    let json = serde_json::json!({
                        "id": info.id.to_string(),
                        "epoch": info.key_epoch,
                        "seq": info.update_seq,
                        "tier": format!("{:?}", info.tier),
                        "ciphertext_len": info.ciphertext_len,
                    });
                    Ok(json.to_string())
                }
            }
        }
    }

    /// Add a generated password/passphrase to history.
    /// Payload: `{ "value": "...", "kind": "password", "params": { "length": 16, ... } }`
    /// Returns the updated history list (display-capped, newest first).
    pub async fn generator_history_add(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        VaultState::ensure_managing_device(self.0.vault_path.as_path(), handle.device_id).await?;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;

        let value = v["value"]
            .as_str()
            .ok_or("Missing 'value' field")?
            .to_string();
        let kind_str = v["kind"].as_str().unwrap_or("password");
        let kind = match kind_str {
            "passphrase" => baluard_core::types::GeneratorKind::Passphrase,
            _ => baluard_core::types::GeneratorKind::Password,
        };
        let params: baluard_core::types::GeneratorParams = serde_json::from_value(
            v["params"].clone(),
        )
        .unwrap_or(baluard_core::types::GeneratorParams {
            length: if matches!(kind, baluard_core::types::GeneratorKind::Password) {
                16
            } else {
                5
            },
            upper: true,
            numbers: true,
            symbols: true,
            separator: None,
        });

        let entry = baluard_core::types::GeneratorHistoryEntry {
            value,
            kind,
            params,
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
        };

        let display = handle
            .ciphers()
            .add_generator_history_entry(entry)
            .map_err(|e| format!("{e}"))?;

        serde_json::to_string(&display).map_err(|e| format!("JSON serialization: {e}"))
    }

    /// List generator history (display-capped, newest first).
    pub async fn generator_history_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        let display = handle
            .ciphers()
            .list_generator_history_display()
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&display).map_err(|e| format!("JSON serialization: {e}"))
    }

    /// Clear all generator history.
    pub async fn generator_history_clear(&self) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        VaultState::ensure_managing_device(self.0.vault_path.as_path(), handle.device_id).await?;
        handle
            .ciphers()
            .clear_generator_history()
            .map_err(|e| format!("{e}"))
    }

    // ── Passkey ceremony (Phase 1) ──

    /// List passkey ciphers, optionally filtered by rp_id.
    /// Payload: `{ "rp_id": "example.com" }` or `{}` for all.
    pub async fn passkey_list(&self, payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }

        let v: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
        let rp_filter = v["rp_id"].as_str().filter(|s| !s.is_empty());

        // TODO(Phase 2): Replace N+1 pattern with batch get method.
        // Performance matters for browser extension autofill trigger.
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;
        let mut passkeys = Vec::new();
        for meta in &metas {
            if meta.cipher_type != baluard_core::types::CipherType::Login {
                continue;
            }
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id)
                && let baluard_core::types::CipherKind::Login(data) = &c.kind
            {
                let has_password = data.password.is_some();
                if let Some(ref fido2_list) = data.fido2_credentials {
                    for pk in fido2_list {
                        if rp_filter.is_none_or(|rp| pk.rp_id == rp) {
                            passkeys.push(serde_json::json!({
                                "id": meta.id.to_string(),
                                "login_name": meta.name,
                                "has_password": has_password,
                                "pk_name": pk.name,
                                "cipher_type": "login",
                                "favorite": meta.favorite,
                                "rp_id": pk.rp_id,
                                "rp_name": pk.rp_name,
                                "user_name": pk.user_name,
                                "credential_id": pk.credential_id,
                                "counter": pk.counter,
                                "private_key_missing": pk.private_key_missing,
                            }));
                        }
                    }
                }
            }
        }

        Ok(serde_json::to_string(&passkeys).unwrap_or_else(|_| "[]".into()))
    }

    /// Start a registration ceremony. Runs passkey-rs ceremony, caches result.
    /// Payload: `{ "rp_id": "...", "rp_name": "...", "user_name": "...", "user_display_name": "...", "origin": "https://..." }`
    pub async fn passkey_challenge_register(&self, payload: &str) -> Result<String, String> {
        use baluard_core::crypto::webauthn::{CeremonyState, run_registration};
        use baluard_core::vault::handle::CipherRead;

        self.0.ceremony_cache.evict_expired().await;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let rp_id = v["rp_id"].as_str().ok_or("Missing 'rp_id'")?.to_string();
        let rp_name = v["rp_name"].as_str().unwrap_or(&rp_id).to_string();
        let user_name = v["user_name"].as_str().unwrap_or("").to_string();
        let user_display_name = v["user_display_name"]
            .as_str()
            .unwrap_or(&user_name)
            .to_string();
        let origin_str = v["origin"].as_str().ok_or("Missing 'origin'")?;
        let origin = url::Url::parse(origin_str).map_err(|e| format!("Invalid origin: {e}"))?;
        let user_id: Vec<u8> = v["user_id"]
            .as_str()
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
            .unwrap_or_else(|| rand::random::<[u8; 32]>().to_vec());

        // Build passkey index from vault
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;
        let mut ciphers = Vec::new();
        for meta in &metas {
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id) {
                // Only Logins with passkeys matter: cloning everything
                // copies the whole vault's plaintext into heap.
                if let baluard_core::types::CipherKind::Login(ref d) = c.kind {
                    if d.fido2_credentials.as_ref().is_none_or(|v| v.is_empty()) {
                        continue;
                    }
                    ciphers.push(c.clone());
                }
            }
        }
        let index = baluard_core::crypto::webauthn::PasskeyIndex::from_boxed_ciphers(&ciphers);
        drop(guard);

        let result = run_registration(
            &origin,
            rp_id.clone(),
            rp_name.clone(),
            user_name.clone(),
            user_display_name.clone(),
            user_id.clone(),
            &index,
        )
        .await?;

        let ceremony_id = hex::encode(rand::random::<[u8; 32]>());

        // SEC-1: the fresh private key stays in the ceremony cache. The
        // response carries only public metadata; finish_register reads
        // the passkey back from the cache, never from the client echo.
        let mut pk_public = serde_json::to_value(&result.passkey_data)
            .map_err(|e| format!("Serialize error: {e}"))?;
        baluard_core::wire::redact_passkey_json(&mut pk_public);

        self.0
            .ceremony_cache
            .insert(
                ceremony_id.clone(),
                CeremonyState::Registration {
                    rp_id,
                    rp_name,
                    user_name,
                    user_display_name,
                    user_id,
                    passkey_data: Box::new(result.passkey_data),
                    created_at: std::time::Instant::now(),
                },
            )
            .await;

        let response = serde_json::json!({
            "ceremony_id": ceremony_id,
            "credential_id": result.credential_id_b64,
            "attestation_response": serde_json::from_str::<serde_json::Value>(&result.attestation_response)
                .unwrap_or_default(),
            "passkey_data": pk_public,
        });

        Ok(response.to_string())
    }

    /// Complete a registration ceremony. Saves passkey to vault.
    /// Payload: `{ "ceremony_id": "...", "credential_id": "..." }`
    ///
    /// SEC-1: the passkey comes from the ceremony cache, not from the
    /// client — the challenge_register response redacts key material,
    /// so no client could supply it anyway.
    pub async fn passkey_finish_register(&self, payload: &str) -> Result<String, String> {
        use baluard_core::crypto::webauthn::CeremonyState;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let ceremony_id = v["ceremony_id"].as_str().ok_or("Missing 'ceremony_id'")?;

        // Validate before consuming: a locked vault must not destroy the
        // pending ceremony (the RP has already registered the credential).
        let state = self
            .0
            .ceremony_cache
            .get(ceremony_id)
            .await
            .ok_or("Ceremony not found or expired")?;
        let pk_data = match &state {
            CeremonyState::Registration { passkey_data, .. } => passkey_data.as_ref().clone(),
            _ => return Err("Expected registration ceremony".into()),
        };
        {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked".into());
            }
        }
        if let Some(echoed) = v["credential_id"].as_str()
            && echoed != pk_data.credential_id
        {
            return Err("credential_id does not match this ceremony".into());
        }

        let _state = self
            .0
            .ceremony_cache
            .remove(ceremony_id)
            .await
            .ok_or("Ceremony expired during validation")?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;

        // Find existing Login cipher for this RP, or create one
        let mut found_id = None;
        for meta in &metas {
            if meta.cipher_type != baluard_core::types::CipherType::Login {
                continue;
            }
            use baluard_core::vault::handle::CipherRead;
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id)
                && let baluard_core::types::CipherKind::Login(data) = &c.kind
            {
                // Registrable-domain match: a substring hit would file
                // the passkey under lookalike hosts (ex.com vs
                // annex.com, ex.com.evil.tld).
                if data.uris.iter().any(|u| {
                    baluard_core::types::UriMatchStrategy::Domain.matches(&u.uri, &pk_data.rp_id)
                }) {
                    found_id = Some(meta.id);
                    break;
                }
            }
        }

        if let Some(id) = found_id {
            // Append passkey to existing Login cipher
            use baluard_core::vault::handle::CipherRead;
            let cipher = match handle.ciphers().get_cipher(id) {
                Ok(CipherRead::Decrypted(c)) => c,
                _ => return Err("Cipher not found".into()),
            };
            if let baluard_core::types::CipherKind::Login(mut data) = cipher.kind.clone() {
                let mut list = data.fido2_credentials.take().unwrap_or_default();
                list.push(pk_data.clone());
                data.fido2_credentials = Some(list);
                let input = baluard_core::types::CipherInput {
                    name: cipher.name.clone(),
                    folder_id: cipher.folder_id,
                    collection_id: None,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    tags: cipher.tags.clone(),
                    kind: baluard_core::types::CipherKind::Login(data),
                    notes: cipher.notes.clone(),
                    custom_fields: cipher.custom_fields.clone(),
                    created_at: Some(cipher.created_at),
                    password_history: cipher.password_history.clone(),
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                };
                handle
                    .ciphers_mut()
                    .update_cipher(id, &input)
                    .map_err(|e| e.to_string())?;
                return Ok(serde_json::json!({
                    "id": id.to_string(),
                    "credential_id": pk_data.credential_id,
                })
                .to_string());
            }
            Err("Expected Login kind".into())
        } else {
            // Create new Login cipher with passkey
            let mut login = baluard_core::types::LoginData::default();
            login.username = pk_data.user_name.clone();
            login.uris = vec![baluard_core::types::LoginUri {
                uri: format!("https://{}", pk_data.rp_id),
                match_strategy: baluard_core::types::UriMatchStrategy::Domain,
            }];
            login.fido2_credentials = Some(vec![pk_data.clone()]);
            let input = baluard_core::types::CipherInput {
                name: pk_data
                    .rp_name
                    .clone()
                    .unwrap_or_else(|| pk_data.rp_id.clone()),
                folder_id: None,
                collection_id: None,
                favorite: false,
                reprompt: false,
                tags: vec!["passkey".to_string()],
                kind: baluard_core::types::CipherKind::Login(login),
                notes: None,
                custom_fields: Vec::new(),
                created_at: None,
                password_history: Vec::new(),
                attachments: Vec::new(),
                archived: false,
            };
            let cipher_id = handle
                .ciphers_mut()
                .add_cipher(&input)
                .map_err(|e| e.to_string())?;
            Ok(serde_json::json!({
                "id": cipher_id.to_string(),
                "credential_id": pk_data.credential_id,
            })
            .to_string())
        }
    }

    /// Start an assertion ceremony. Runs passkey-rs assertion, caches result.
    /// Payload: `{ "rp_id": "example.com", "origin": "https://example.com" }`
    pub async fn passkey_challenge_assert(&self, payload: &str) -> Result<String, String> {
        use baluard_core::crypto::webauthn::{CeremonyState, run_assertion};
        use baluard_core::vault::handle::CipherRead;

        self.0.ceremony_cache.evict_expired().await;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let rp_id = v["rp_id"].as_str().ok_or("Missing 'rp_id'")?.to_string();
        let origin_str = v["origin"].as_str().ok_or("Missing 'origin'")?;
        let origin = url::Url::parse(origin_str).map_err(|e| format!("Invalid origin: {e}"))?;

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;
        let mut ciphers = Vec::new();
        for meta in &metas {
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id) {
                // Only Logins with passkeys matter: cloning everything
                // copies the whole vault's plaintext into heap.
                if let baluard_core::types::CipherKind::Login(ref d) = c.kind {
                    if d.fido2_credentials.as_ref().is_none_or(|v| v.is_empty()) {
                        continue;
                    }
                    ciphers.push(c.clone());
                }
            }
        }
        let index = baluard_core::crypto::webauthn::PasskeyIndex::from_boxed_ciphers(&ciphers);
        drop(guard);

        let result = run_assertion(&origin, &rp_id, &index).await?;

        let ceremony_id = hex::encode(rand::random::<[u8; 32]>());

        self.0
            .ceremony_cache
            .insert(
                ceremony_id.clone(),
                CeremonyState::Assertion {
                    rp_id,
                    created_at: std::time::Instant::now(),
                },
            )
            .await;

        let response = serde_json::json!({
            "ceremony_id": ceremony_id,
            "credential_id": result.credential_id_b64,
            "new_counter": result.new_counter,
            "assertion_response": serde_json::from_str::<serde_json::Value>(&result.assertion_response)
                .unwrap_or_default(),
        });

        Ok(response.to_string())
    }

    /// Complete an assertion ceremony. Updates counter in vault.
    /// Payload: `{ "ceremony_id": "...", "credential_id": "...", "new_counter": 42 }`
    ///
    /// SECURITY NOTE (Phase 1 only): credential_id and new_counter are echoed
    /// from the challenge_assert response. Phase 2 MUST store these in
    /// CeremonyState::Assertion and verify credential_id belongs to the RP
    /// from the ceremony. A malicious client could otherwise forge counters
    /// or update cross-RP credentials.
    pub async fn passkey_finish_assert(&self, payload: &str) -> Result<String, String> {
        use baluard_core::crypto::webauthn::CeremonyState;
        use baluard_core::vault::handle::CipherRead;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let ceremony_id = v["ceremony_id"].as_str().ok_or("Missing 'ceremony_id'")?;

        // Validate before consuming: a locked vault or malformed payload
        // must not destroy the pending ceremony.
        let state = self
            .0
            .ceremony_cache
            .get(ceremony_id)
            .await
            .ok_or("Ceremony not found or expired")?;
        match &state {
            CeremonyState::Assertion { .. } => {}
            _ => return Err("Expected assertion ceremony".into()),
        }

        let credential_id_b64 = v["credential_id"]
            .as_str()
            .ok_or("Missing 'credential_id'")?;
        let new_counter = v["new_counter"]
            .as_u64()
            .ok_or("Missing 'new_counter'")?
            .min(u32::MAX as u64) as u32;

        {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked".into());
            }
        }

        self.0
            .ceremony_cache
            .remove(ceremony_id)
            .await
            .ok_or("Ceremony expired during validation")?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;

        for meta in &metas {
            if meta.cipher_type != baluard_core::types::CipherType::Login {
                continue;
            }
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id)
                && let baluard_core::types::CipherKind::Login(ref data) = c.kind
                && let Some(ref mut fido2_list) = data.fido2_credentials.clone()
            {
                for pk in fido2_list.iter_mut() {
                    if pk.credential_id == credential_id_b64 {
                        pk.counter = pk.counter.max(new_counter);
                        // Field assignment, not struct-update: the
                        // functional-update tail would move fields out
                        // of a Drop type.
                        let mut updated_login = data.clone();
                        updated_login.fido2_credentials = Some(fido2_list.clone());
                        let input = baluard_core::types::CipherInput {
                            name: c.name.clone(),
                            folder_id: c.folder_id,
                            collection_id: None,
                            favorite: c.favorite,
                            reprompt: c.reprompt,
                            tags: c.tags.clone(),
                            kind: baluard_core::types::CipherKind::Login(updated_login),
                            notes: c.notes.clone(),
                            custom_fields: c.custom_fields.clone(),
                            created_at: Some(c.created_at),
                            password_history: c.password_history.clone(),
                            attachments: c.attachments.clone(),
                            archived: c.archived,
                        };
                        handle
                            .ciphers_mut()
                            .update_cipher(meta.id, &input)
                            .map_err(|e| e.to_string())?;
                        return Ok(serde_json::json!({
                            "credential_id": credential_id_b64,
                            "counter": new_counter,
                        })
                        .to_string());
                    }
                }
            }
        }

        Err(format!("Passkey credential not found: {credential_id_b64}"))
    }

    /// Delete a specific passkey credential from a Login cipher.
    /// Payload: `{ "id": "<uuid>", "credential_id": "<base64url>" }`
    /// If the Login has no other data after removal, deletes the cipher entirely.
    pub async fn passkey_delete(&self, payload: &str) -> Result<(), String> {
        use baluard_core::vault::handle::CipherRead;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let id_str = v["id"].as_str().ok_or("Missing 'id'")?;
        let credential_id = v["credential_id"]
            .as_str()
            .ok_or("Missing 'credential_id'")?;
        let id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;

        let cipher = match handle.ciphers().get_cipher(id) {
            Ok(CipherRead::Decrypted(c)) => c,
            _ => return Err("Cipher not found or not decrypted".into()),
        };
        match &cipher.kind {
            baluard_core::types::CipherKind::Login(data) => {
                let mut fido2_list = match data.fido2_credentials.clone() {
                    Some(list) if !list.is_empty() => list,
                    _ => return Err("Cipher has no passkeys".into()),
                };
                let before = fido2_list.len();
                fido2_list.retain(|pk| pk.credential_id != credential_id);
                if fido2_list.len() == before {
                    return Err(format!("Credential not found: {credential_id}"));
                }
                if fido2_list.is_empty()
                    && data.username.is_none()
                    && data.password.is_none()
                    && data.uris.is_empty()
                    && data.totp_uri.is_none()
                {
                    drop(cipher);
                    return handle
                        .ciphers()
                        .delete_cipher(id)
                        .map_err(|e| e.to_string());
                }
                // An empty list must stay an explicit Some: the core
                // merge treats None as "keep existing credentials", so
                // flattening it here would silently fail the delete.
                // Field assignment, not struct-update: the functional-update
                // tail would move fields out of a Drop type.
                let mut updated_data = data.clone();
                updated_data.fido2_credentials = Some(fido2_list);
                let input = baluard_core::types::CipherInput {
                    name: cipher.name.clone(),
                    folder_id: cipher.folder_id,
                    collection_id: None,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    tags: cipher.tags.clone(),
                    kind: baluard_core::types::CipherKind::Login(updated_data),
                    notes: cipher.notes.clone(),
                    custom_fields: cipher.custom_fields.clone(),
                    created_at: Some(cipher.created_at),
                    password_history: cipher.password_history.clone(),
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                };
                drop(cipher);
                handle
                    .ciphers_mut()
                    .update_cipher(id, &input)
                    .map_err(|e| e.to_string())
            }
            _ => Err("Not a Login cipher".into()),
        }
    }

    /// Rename a specific passkey credential within a Login cipher.
    /// Payload: `{ "id": "<uuid>", "credential_id": "<base64url>", "name": "new name" }`
    /// Updates `PasskeyData.name` on the matching credential. Does NOT
    /// change the Login cipher's display name.
    pub async fn passkey_rename(&self, payload: &str) -> Result<(), String> {
        use baluard_core::vault::handle::CipherRead;

        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let id_str = v["id"].as_str().ok_or("Missing 'id'")?;
        let credential_id = v["credential_id"]
            .as_str()
            .ok_or("Missing 'credential_id'")?;
        let new_name = v["name"].as_str().ok_or("Missing 'name'")?;
        let id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;

        let cipher = match handle.ciphers().get_cipher(id) {
            Ok(CipherRead::Decrypted(c)) => c,
            _ => return Err("Cipher not found or not decrypted".into()),
        };
        match &cipher.kind {
            baluard_core::types::CipherKind::Login(data) => {
                let mut fido2_list = match data.fido2_credentials.clone() {
                    Some(list) if !list.is_empty() => list,
                    _ => return Err("Cipher has no passkeys".into()),
                };
                let found = fido2_list
                    .iter_mut()
                    .find(|pk| pk.credential_id == credential_id);
                match found {
                    Some(pk) => pk.name = Some(new_name.to_string()),
                    None => return Err(format!("Credential not found: {credential_id}")),
                }
                // Field assignment, not struct-update: the functional-update
                // tail would move fields out of a Drop type.
                let mut updated_data = data.clone();
                updated_data.fido2_credentials = Some(fido2_list);
                let input = baluard_core::types::CipherInput {
                    name: cipher.name.clone(),
                    folder_id: cipher.folder_id,
                    collection_id: None,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    tags: cipher.tags.clone(),
                    kind: baluard_core::types::CipherKind::Login(updated_data),
                    notes: cipher.notes.clone(),
                    custom_fields: cipher.custom_fields.clone(),
                    created_at: Some(cipher.created_at),
                    password_history: cipher.password_history.clone(),
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                };
                drop(cipher);
                handle
                    .ciphers_mut()
                    .update_cipher(id, &input)
                    .map_err(|e| e.to_string())
            }
            _ => Err("Not a Login cipher".into()),
        }
    }

    // ── Provider-grade passkey ceremonies (ADR 0095 §8) ──
    //
    // The Android credential-provider surface. Pending credentials stay
    // Rust-side behind ceremony ids (SEC-1); responses are
    // PublicKeyCredential.toJSON()-shaped strings handed straight back to the
    // calling platform.

    fn vault_passkey_index(
        &self,
        guard: &tokio::sync::RwLockReadGuard<'_, Option<VaultHandle>>,
    ) -> Result<baluard_core::crypto::webauthn::PasskeyIndex, String> {
        use baluard_core::vault::handle::CipherRead;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| e.to_string())?;
        let mut ciphers = Vec::new();
        for meta in &metas {
            if let Ok(CipherRead::Decrypted(ref c)) = handle.ciphers().get_cipher(meta.id) {
                // Only Logins with passkeys matter: cloning everything
                // copies the whole vault's plaintext into heap.
                if let baluard_core::types::CipherKind::Login(ref d) = c.kind {
                    if d.fido2_credentials.as_ref().is_none_or(|v| v.is_empty()) {
                        continue;
                    }
                    ciphers.push(c.clone());
                }
            }
        }
        Ok(baluard_core::crypto::webauthn::PasskeyIndex::from_boxed_ciphers(&ciphers))
    }

    /// Run a provider registration ceremony. Args are discrete (UniFFI calls
    /// this directly): the RP's create-options JSON, the validated origin, an
    /// optional base64url clientDataHash from a privileged browser caller,
    /// and the per-call UV grant.
    ///
    /// Returns `{ ceremony_id, attestation_response, rp_id, credential_id,
    /// user_name }`; the fresh credential is held pending until
    /// `passkey_store_registered` consumes it.
    pub async fn passkey_provider_register(
        &self,
        request_json: &str,
        origin: &str,
        client_data_json_b64: Option<&str>,
        client_data_hash_b64: Option<&str>,
        user_verified: bool,
    ) -> Result<String, String> {
        use base64::Engine;

        self.0.ceremony_cache.evict_expired().await;
        let origin_url = url::Url::parse(origin).map_err(|e| format!("Invalid origin: {e}"))?;
        let decode_b64 = |b64: Option<&str>| match b64.filter(|s| !s.is_empty()) {
            Some(s) => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s.trim_end_matches('='))
                .map(Some)
                .map_err(|_| "client data is not valid base64url".to_string()),
            None => Ok(None),
        };
        let client_data_json = decode_b64(client_data_json_b64)?;
        let client_data_hash = decode_b64(client_data_hash_b64)?;

        let guard = self.0.inner.read().await;
        let index = self.vault_passkey_index(&guard)?;
        drop(guard);

        let result = baluard_core::crypto::webauthn::run_provider_registration(
            &origin_url,
            request_json,
            client_data_json,
            client_data_hash,
            user_verified,
            &index,
        )
        .await?;

        let ceremony_id = hex::encode(rand::random::<[u8; 32]>());
        self.0
            .ceremony_cache
            .insert(
                ceremony_id.clone(),
                CeremonyState::ProviderRegistration {
                    passkey_data: Box::new(result.passkey_data.clone()),
                    rp_id: result.rp_id.clone(),
                    user_name: result.user_name.clone(),
                    created_at: std::time::Instant::now(),
                },
            )
            .await;

        Ok(serde_json::json!({
            "ceremony_id": ceremony_id,
            "attestation_response": serde_json::from_str::<serde_json::Value>(
                &result.attestation_response,
            )
            .unwrap_or_default(),
            "rp_id": result.rp_id,
            "credential_id": result.credential_id_b64,
            "user_name": result.user_name,
        })
        .to_string())
    }

    /// Run a provider assertion ceremony for one selected credential.
    /// Returns `{ ceremony_id, assertion_response, new_counter }`.
    pub async fn passkey_provider_assert(
        &self,
        request_json: &str,
        origin: &str,
        credential_id: &str,
        client_data_json_b64: Option<&str>,
        client_data_hash_b64: Option<&str>,
        user_verified: bool,
    ) -> Result<String, String> {
        use base64::Engine;

        self.0.ceremony_cache.evict_expired().await;
        let origin_url = url::Url::parse(origin).map_err(|e| format!("Invalid origin: {e}"))?;
        let decode_b64 = |b64: Option<&str>| match b64.filter(|s| !s.is_empty()) {
            Some(s) => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(s.trim_end_matches('='))
                .map(Some)
                .map_err(|_| "client data is not valid base64url".to_string()),
            None => Ok(None),
        };
        let client_data_json = decode_b64(client_data_json_b64)?;
        let client_data_hash = decode_b64(client_data_hash_b64)?;

        let guard = self.0.inner.read().await;
        let index = self.vault_passkey_index(&guard)?;
        drop(guard);

        let result = baluard_core::crypto::webauthn::run_provider_assertion(
            &origin_url,
            request_json,
            credential_id,
            client_data_json,
            client_data_hash,
            user_verified,
            &index,
        )
        .await?;

        let ceremony_id = hex::encode(rand::random::<[u8; 32]>());
        self.0
            .ceremony_cache
            .insert(
                ceremony_id.clone(),
                CeremonyState::ProviderAssertion {
                    cipher_id: result.cipher_id,
                    credential_id: result.credential_id_b64.clone(),
                    new_counter: result.new_counter,
                    created_at: std::time::Instant::now(),
                },
            )
            .await;

        Ok(serde_json::json!({
            "ceremony_id": ceremony_id,
            "assertion_response": serde_json::from_str::<serde_json::Value>(
                &result.assertion_response,
            )
            .unwrap_or_default(),
            "new_counter": result.new_counter,
        })
        .to_string())
    }

    /// Consume a pending provider registration: file the credential into the
    /// chosen existing Login (`cipher_id`) or a new one built from
    /// `new_login` (`{name, username?, uri?}`; uri defaults to
    /// `https://<rp_id>`). Pending state lives only Rust-side, so nothing
    /// client-supplied can choose the key material.
    pub async fn passkey_store_registered(
        &self,
        ceremony_id: &str,
        cipher_id: Option<&str>,
        new_login: Option<&str>,
    ) -> Result<String, String> {
        // Peek-validate-then-remove: a locked vault or malformed input must
        // not consume the pending ceremony (the fresh passkey exists only in
        // this cache; losing it here would lock the user out of the RP).
        let state = self
            .0
            .ceremony_cache
            .get(ceremony_id)
            .await
            .ok_or("Ceremony not found or expired")?;
        let (pk_data, rp_id) = match &state {
            CeremonyState::ProviderRegistration {
                passkey_data: boxed_pk,
                rp_id,
                ..
            } => ((**boxed_pk).clone(), rp_id.clone()),
            _ => return Err("Expected a provider registration ceremony".into()),
        };
        {
            let guard = self.0.inner.read().await;
            let handle = guard
                .as_ref()
                .ok_or("Vault is locked. Unlock first.".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
        }
        let parsed_cipher_id = match cipher_id.filter(|s| !s.is_empty()) {
            Some(id_str) => {
                Some(uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?)
            }
            None => None,
        };
        let new_login_value: Option<serde_json::Value> = match new_login.filter(|s| !s.is_empty()) {
            Some(s) => {
                Some(serde_json::from_str(s).map_err(|e| format!("Invalid new_login: {e}"))?)
            }
            None => None,
        };

        // Consume the ceremony; values from the peeked clone stay valid (a
        // concurrent consumer would have made remove() return None here).
        self.0
            .ceremony_cache
            .remove(ceremony_id)
            .await
            .ok_or("Ceremony expired during validation")?;

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;

        if let Some(id) = parsed_cipher_id {
            // (existing-cipher append below holds the write guard throughout)
            use baluard_core::vault::handle::CipherRead;
            let cipher = match handle.ciphers().get_cipher(id) {
                Ok(CipherRead::Decrypted(c)) => c,
                _ => return Err("Cipher not found".into()),
            };
            match &cipher.kind {
                baluard_core::types::CipherKind::Login(data) => {
                    let mut list = data.fido2_credentials.clone().unwrap_or_default();
                    list.push(pk_data.clone());
                    let mut updated = data.clone();
                    updated.fido2_credentials = Some(list);
                    let input = baluard_core::types::CipherInput {
                        name: cipher.name.clone(),
                        folder_id: cipher.folder_id,
                        collection_id: None,
                        favorite: cipher.favorite,
                        reprompt: cipher.reprompt,
                        tags: cipher.tags.clone(),
                        kind: baluard_core::types::CipherKind::Login(updated),
                        notes: cipher.notes.clone(),
                        custom_fields: cipher.custom_fields.clone(),
                        created_at: Some(cipher.created_at),
                        password_history: cipher.password_history.clone(),
                        attachments: cipher.attachments.clone(),
                        archived: cipher.archived,
                    };
                    drop(cipher);
                    handle
                        .ciphers_mut()
                        .update_cipher(id, &input)
                        .map_err(|e| e.to_string())?;
                    return Ok(serde_json::json!({
                        "cipher_id": id.to_string(),
                        "credential_id": pk_data.credential_id,
                    })
                    .to_string());
                }
                _ => return Err("Not a Login cipher".into()),
            }
        }

        // New login. Rides the state-layer add path so family/org vaults get
        // the member add-routing defaults instead of a flat admin-only write.
        let login: serde_json::Value = new_login_value.unwrap_or_else(|| serde_json::json!({}));
        let name = login["name"]
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| pk_data.rp_name.clone().unwrap_or_else(|| rp_id.clone()));
        let username = login["username"].as_str().map(|s| s.to_string());
        let uri = login["uri"]
            .as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("https://{}", pk_data.rp_id));
        let mut login = baluard_core::types::LoginData::default();
        login.username = username;
        login.uris = vec![baluard_core::types::LoginUri {
            uri,
            match_strategy: baluard_core::types::UriMatchStrategy::Domain,
        }];
        login.fido2_credentials = Some(vec![pk_data.clone()]);
        let input = baluard_core::types::CipherInput {
            name,
            folder_id: None,
            collection_id: None,
            favorite: false,
            reprompt: false,
            tags: vec!["passkey".to_string()],
            kind: baluard_core::types::CipherKind::Login(login),
            notes: None,
            custom_fields: Vec::new(),
            created_at: None,
            password_history: Vec::new(),
            attachments: Vec::new(),
            archived: false,
        };
        let payload = serde_json::to_string(&input).map_err(|e| format!("Serialize error: {e}"))?;
        drop(guard);
        let cipher_id = self.add_cipher(&payload).await.map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "cipher_id": cipher_id,
            "credential_id": pk_data.credential_id,
        })
        .to_string())
    }

    /// Consume a pending provider assertion. Synced-model counters stay zero,
    /// so this is normally a no-op; a nonzero counter is written back to the
    /// credential (max of stored and observed).
    pub async fn passkey_consume_assertion(&self, ceremony_id: &str) -> Result<String, String> {
        let state = self
            .0
            .ceremony_cache
            .remove(ceremony_id)
            .await
            .ok_or("Ceremony not found or expired")?;
        let (cipher_id, credential_id, new_counter) = match &state {
            CeremonyState::ProviderAssertion {
                cipher_id,
                credential_id,
                new_counter,
                ..
            } => (*cipher_id, credential_id.clone(), *new_counter),
            _ => return Err("Expected a provider assertion ceremony".into()),
        };
        if new_counter == 0 {
            return Ok(serde_json::json!({ "recorded": 0 }).to_string());
        }

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        use baluard_core::vault::handle::CipherRead;
        let cipher = match handle.ciphers().get_cipher(cipher_id) {
            Ok(CipherRead::Decrypted(c)) => c,
            _ => return Err("Cipher not found".into()),
        };
        match &cipher.kind {
            baluard_core::types::CipherKind::Login(data) => {
                let mut list = data.fido2_credentials.clone().unwrap_or_default();
                let found = list.iter_mut().find(|pk| pk.credential_id == credential_id);
                let Some(pk) = found else {
                    return Err(format!("Credential not found: {credential_id}"));
                };
                if new_counter > pk.counter {
                    pk.counter = new_counter;
                }
                let recorded = pk.counter;
                let mut updated = data.clone();
                updated.fido2_credentials = Some(list);
                let input = baluard_core::types::CipherInput {
                    name: cipher.name.clone(),
                    folder_id: cipher.folder_id,
                    collection_id: None,
                    favorite: cipher.favorite,
                    reprompt: cipher.reprompt,
                    tags: cipher.tags.clone(),
                    kind: baluard_core::types::CipherKind::Login(updated),
                    notes: cipher.notes.clone(),
                    custom_fields: cipher.custom_fields.clone(),
                    created_at: Some(cipher.created_at),
                    password_history: cipher.password_history.clone(),
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                };
                drop(cipher);
                handle
                    .ciphers_mut()
                    .update_cipher(cipher_id, &input)
                    .map_err(|e| e.to_string())?;
                Ok(serde_json::json!({ "recorded": recorded }).to_string())
            }
            _ => Err("Not a Login cipher".into()),
        }
    }

    /// Fetch a favicon for a given domain/URI.
    ///
    /// Origin-first pipeline (Bitwarden-style, but site-before-Google:
    /// the site only sees one anonymous hit and Google is only consulted
    /// when the site publishes no icon):
    /// 1. `https://{domain}/favicon.ico`, then `.png`, then `.jpg`
    /// 2. scrape the page for `<link rel*="icon">` targets
    /// 3. Google's favicon service as last resort
    ///
    /// Every hop passes an SSRF guard: private, loopback, link-local and
    /// CGNAT addresses are refused by name and by DNS resolution, and
    /// redirects must stay https + public. Payload: plain string (domain
    /// or full URI). Returns JSON `{data, mime}` or empty string when
    /// disabled or nothing was found.
    pub async fn fetch_favicon(&self, payload: &str) -> Result<String, String> {
        // Check if favicon fetching is enabled. No open (or locked) vault
        // fails closed: the fetch never runs on a stale opt-in.
        {
            let guard = self.0.inner.read().await;
            let Some(handle) = guard.as_ref() else {
                return Ok(String::new());
            };
            if !handle.is_unlocked() {
                return Ok(String::new());
            }
            let settings = handle.get_settings().map_err(|e| format!("{e}"))?;
            // H7 fix: default-off. Only fetch when explicitly enabled.
            if !matches!(settings.fetch_favicons, Some(true)) {
                return Ok(String::new());
            }
        }

        // Extract domain from payload (could be full URI or bare domain)
        let domain = Self::extract_domain(payload.trim());
        if domain.is_empty() || !Self::host_fetchable_str(&domain) {
            return Ok(String::new());
        }
        if !Self::host_resolves_public(&domain).await {
            return Ok(String::new());
        }

        let client = match Self::build_icon_client() {
            Some(c) => c,
            None => return Ok(String::new()),
        };

        // Overall deadline: a dead network must not stall the caller for
        // the full sum of per-request timeouts (~40s sequential worst
        // case). 12s covers the happy path (DNS + one 200 probe) with
        // room for one fallback.
        match tokio::time::timeout(
            std::time::Duration::from_secs(12),
            Self::crawl_site_icon(&client, &domain),
        )
        .await
        {
            Ok(Some(icon)) => Ok(icon),
            _ => Ok(String::new()),
        }
    }

    /// The domain crawl shared by the one-shot favicon.get route and the
    /// batch backfill job: well-known static paths first, then the page
    /// scrape, then Google's favicon service. Callers own the deadline and
    /// the SSRF guards; this only probes.
    pub(crate) async fn crawl_site_icon(client: &reqwest::Client, domain: &str) -> Option<String> {
        // 1-3. Well-known static paths, cheapest probes first.
        for path in Self::STATIC_ICON_PATHS {
            let url = format!("https://{domain}{path}");
            if let Some(icon) = Self::try_fetch_icon(client, &url, Self::STATIC_PROBE_TIMEOUT).await
            {
                return Some(icon);
            }
        }

        // 4. Scrape the page for <link rel="...icon..."> targets.
        for url in Self::scrape_icon_links(client, domain).await {
            if let Some(icon) = Self::try_fetch_icon(client, &url, Self::STATIC_PROBE_TIMEOUT).await
            {
                return Some(icon);
            }
        }

        // 5. Google's favicon service, last resort.
        Self::try_fetch_icon(
            client,
            &Self::favicon_url(domain),
            Self::HEAVY_PROBE_TIMEOUT,
        )
        .await
    }

    /// Well-known favicon paths, in probe order. favicon.ico stays first:
    /// it is by far the most common.
    const STATIC_ICON_PATHS: [&'static str; 3] = ["/favicon.ico", "/favicon.png", "/favicon.jpg"];

    // Probe ceilings by rung: icon files are tiny and a live host answers
    // in under a second, so a hung static probe or scraped link cannot eat
    // the caller's whole entry budget before the page scrape (icon tags
    // live in the head, served early) and the Google fallback get their
    // turn. HEAVY is also the shared client's per-request default.
    const STATIC_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);
    const PAGE_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
    const HEAVY_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

    /// Shared HTTP client for icon fetching: short timeout, https-only
    /// redirects, and every redirect hop re-checked against the plain-name
    /// SSRF guard so a redirect cannot bounce into localhost or a private
    /// range by name. (DNS is re-checked per candidate host by
    /// [Self::host_resolves_public]; redirect hops to a public name that
    /// resolves privately are out of scope for a client-side fetcher.)
    pub(crate) fn build_icon_client() -> Option<reqwest::Client> {
        reqwest::Client::builder()
            .timeout(Self::HEAVY_PROBE_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()
    }

    /// Perform an HTTPS GET with manual redirect handling (up to 5 hops),
    /// re-running both syntax and DNS-layer SSRF checks on every redirect target.
    async fn get_icon_checked(
        client: &reqwest::Client,
        start_url: &str,
        cap: std::time::Duration,
    ) -> Option<reqwest::Response> {
        let mut current = reqwest::Url::parse(start_url).ok()?;
        for _ in 0..=5 {
            if current.scheme() != "https" {
                return None;
            }
            let host = current.host_str()?.to_string();
            if !Self::host_fetchable_str(&host) || !Self::host_resolves_public(&host).await {
                return None;
            }
            let resp = client.get(current.clone()).timeout(cap).send().await.ok()?;
            if resp.status().is_redirection() {
                let loc = resp
                    .headers()
                    .get(reqwest::header::LOCATION)?
                    .to_str()
                    .ok()?;
                current = current.join(loc).ok()?;
                continue;
            }
            return Some(resp);
        }
        None
    }

    async fn read_bounded_body(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
        if let Some(len) = resp.content_length()
            && len > max_bytes as u64
        {
            return None;
        }
        let mut out = Vec::with_capacity(
            resp.content_length()
                .map(|l| (l as usize).min(max_bytes))
                .unwrap_or(0),
        );
        while let Some(chunk) = resp.chunk().await.ok()? {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return None;
            }
            out.extend_from_slice(&chunk);
        }
        Some(out)
    }

    /// One icon GET: returns base64 JSON when the response looks like a
    /// supported image, None otherwise (a miss means the caller tries the
    /// next candidate). Size cap keeps a misbehaving endpoint from pushing
    /// a huge blob into the cipher envelope.
    async fn try_fetch_icon(
        client: &reqwest::Client,
        url: &str,
        cap: std::time::Duration,
    ) -> Option<String> {
        let resp = Self::get_icon_checked(client, url, cap).await?;
        let data = Self::read_bounded_body(resp, 16_384).await?;
        if data.len() < 4 || !Self::looks_like_image(&data) {
            return None;
        }
        let mime = if data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) {
            "image/png"
        } else if data[0] == 0xFF {
            "image/jpeg"
        } else if data.starts_with(b"RIFF") && data.len() >= 12 && &data[8..12] == b"WEBP" {
            "image/webp"
        } else {
            "image/x-icon"
        };
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &data);
        Some(serde_json::json!({"data": b64, "mime": mime}).to_string())
    }

    fn looks_like_image(data: &[u8]) -> bool {
        data.starts_with(&[0x89, 0x50, 0x4E, 0x47]) // PNG
            || data.starts_with(&[0xFF, 0xD8, 0xFF]) // JPEG
            || data.starts_with(&[0x00, 0x00, 0x01, 0x00]) // ICO
            || data.starts_with(b"RIFF") // WEBP
    }

    /// Plain-name SSRF guard: rejects trivially internal targets —
    /// localhost, dot-less LAN names, and private/loopback/link-local/CGNAT
    /// IP literals. Public IP literals pass; DNS results are re-checked in
    /// [Self::host_resolves_public].
    pub(crate) fn host_fetchable_str(host: &str) -> bool {
        let h = host.trim().trim_end_matches('.');
        let h = h.trim_start_matches('[').trim_end_matches(']');
        if h.is_empty() || !h.contains('.') {
            return false;
        }
        // Non-standard IP encodings (octal 0177.0.0.1, hex 0x7f.0.0.1):
        // IpAddr::parse rejects them, the OS resolver accepts them. A
        // zero-padded all-numeric label or any 0x label means the "host"
        // is an encoded address, not a domain — refuse. Also covers the
        // pure-decimal form via the dot check.
        let looks_encoded = h.split('.').any(|part| {
            part.starts_with("0x")
                || part.starts_with("0X")
                || (part.len() > 1
                    && part.starts_with('0')
                    && part.chars().all(|c| c.is_ascii_digit()))
        });
        if looks_encoded {
            return false;
        }
        match h.parse::<std::net::IpAddr>() {
            Ok(ip) => !Self::ip_is_blocklisted(ip),
            Err(_) => true,
        }
    }

    /// DNS-layer guard: EVERY resolved address must be public. Resolution
    /// failure fails closed.
    pub(crate) async fn host_resolves_public(host: &str) -> bool {
        let h = host.to_string();
        tokio::task::spawn_blocking(move || {
            use std::net::ToSocketAddrs;
            match (h.as_str(), 443u16).to_socket_addrs() {
                Ok(mut addrs) => addrs.all(|addr| !Self::ip_is_blocklisted(addr.ip())),
                Err(_) => false,
            }
        })
        .await
        .unwrap_or(false)
    }

    /// Refuse address ranges that must never be contacted by a favicon
    /// fetch: loopback, private, link-local, CGNAT (Tailscale and
    /// friends), multicast/reserved, and IPv4-mapped IPv6 forms.
    fn ip_is_blocklisted(ip: std::net::IpAddr) -> bool {
        match ip {
            std::net::IpAddr::V4(v4) => matches!(
                v4.octets(),
                [0, ..] // this-network
                    | [10, ..] // private
                    | [127, ..] // loopback
                    | [169, 254, ..] // link-local
                    | [172, 16..=31, ..] // private
                    | [192, 168, ..] // private
                    | [100, 64..=127, ..] // CGNAT
                    | [192, 0, 0, _] // IETF protocol assignments
                    | [198, 18..=19, ..] // benchmarking
                    | [224..=255, ..] // multicast + reserved
            ),
            std::net::IpAddr::V6(v6) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return Self::ip_is_blocklisted(std::net::IpAddr::V4(mapped));
                }
                v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    || matches!(v6.segments(), [0xfe80..=0xfebf, ..]) // link-local
                    || matches!(v6.segments(), [0xfc00..=0xfdff, ..]) // ULA
                    || matches!(v6.segments(), [0x0064, 0xff9b, ..]) // NAT64
                    || matches!(v6.segments(), [0x2002, ..]) // 6to4
                    || matches!(v6.segments(), [0x2001, 0x0000, ..]) // Teredo
            }
        }
    }

    /// Fetch the site's landing page and extract `<link rel*="icon">`
    /// targets, best-first: regular icons before apple-touch variants.
    /// Bounded: pages over 256KB are skipped, at most 3 candidate URLs
    /// come back, and every candidate must be https + fetchable by name.
    async fn scrape_icon_links(client: &reqwest::Client, domain: &str) -> Vec<String> {
        let page_url = format!("https://{domain}/");
        let Some(resp) = Self::get_icon_checked(client, &page_url, Self::PAGE_PROBE_TIMEOUT).await
        else {
            return Vec::new();
        };
        let Some(body) = Self::read_bounded_body(resp, 262_144).await else {
            return Vec::new();
        };
        let html = String::from_utf8_lossy(&body);
        let base = match url::Url::parse(&page_url) {
            Ok(u) => u,
            Err(_) => return Vec::new(),
        };
        let mut plain: Vec<String> = Vec::new();
        let mut apple: Vec<String> = Vec::new();
        for (href, is_apple) in Self::icon_hrefs(&html) {
            if plain.len() + apple.len() >= 3 {
                break;
            }
            let Ok(absolute) = base.join(&href) else {
                continue;
            };
            if absolute.scheme() != "https" {
                continue;
            }
            // Scraped targets are attacker-influenced content: the host
            // must pass the plain-name guard AND resolve public (Review
            // finding #1 — a dotted name like internal.corp passes the
            // name guard but must never be fetched).
            let Some(host) = absolute.host_str() else {
                continue;
            };
            if !Self::host_fetchable_str(host) || !Self::host_resolves_public(host).await {
                continue;
            }
            if is_apple {
                apple.push(absolute.to_string());
            } else {
                plain.push(absolute.to_string());
            }
        }
        plain.extend(apple);
        plain
    }

    /// Hand-rolled `<link>` scan: no HTML parser dependency. Returns
    /// (href, is_apple_touch) pairs in document order for tags whose rel
    /// contains "icon". Attribute values are read from the ORIGINAL text;
    /// only the matching uses a length-preserving lowercased copy.
    fn icon_hrefs(html: &str) -> Vec<(String, bool)> {
        // Comments first, removed from BOTH strings with identical ranges
        // so the lower/orig byte alignment survives. A <link> inside
        // <!-- --> is markup debris, never a live tag.
        let (html, lower) = Self::strip_comments(html);
        let mut out = Vec::new();
        let mut cursor = 0;
        while let Some(found) = lower[cursor..].find("<link") {
            let tag_start = cursor + found;
            let Some(tag_end) = lower[tag_start..].find('>') else {
                break;
            };
            let tag = &lower[tag_start..=tag_start + tag_end];
            let orig = &html[tag_start..=tag_start + tag_end];
            cursor = tag_start + tag_end + 1;
            let Some(rel_val) = Self::tag_attr(tag, orig, "rel") else {
                continue;
            };
            if !rel_val.contains("icon") {
                continue;
            }
            let Some(href) = Self::tag_attr(tag, orig, "href") else {
                continue;
            };
            let href = href.trim();
            if href.is_empty() {
                continue;
            }
            out.push((href.to_string(), rel_val.contains("apple")));
        }
        out
    }

    /// Removes <!-- --> comments from [html] and returns the cleaned
    /// original plus its length-preserving lowercase twin, byte-aligned.
    fn strip_comments(html: &str) -> (String, String) {
        let lower = html.to_ascii_lowercase();
        let mut cleaned = String::with_capacity(html.len());
        let mut cleaned_lower = String::with_capacity(html.len());
        let mut cursor = 0;
        while let Some(found) = lower[cursor..].find("<!--") {
            let start = cursor + found;
            let rest = &lower[start..];
            match rest.find("-->") {
                Some(len) => {
                    cleaned.push_str(&html[cursor..start]);
                    cleaned_lower.push_str(&lower[cursor..start]);
                    cursor = start + len + 3;
                }
                None => break,
            }
        }
        cleaned.push_str(&html[cursor..]);
        cleaned_lower.push_str(&lower[cursor..]);
        (cleaned, cleaned_lower)
    }

    /// Best-effort attribute reader: `name="v"`, `name='v'`, `name=v`.
    /// Attribute NAMES are matched case-insensitively on [tag_lower];
    /// VALUES are sliced from [tag_orig] so their case survives. The two
    /// strings must be byte-aligned slices of the same tag. Slicing is
    /// boundary-checked: a non-boundary offset (cannot happen with the
    /// ASCII-lowercase invariant, but must never panic) yields None.
    fn tag_attr(tag_lower: &str, tag_orig: &str, name: &str) -> Option<String> {
        for quote in ['"', '\''] {
            let pat = format!("{name}={quote}");
            if let Some(p) = tag_lower.find(&pat) {
                let start = p + pat.len();
                let rest = &tag_lower[start..];
                let end = rest.find(quote).unwrap_or(rest.len());
                return tag_orig.get(start..start + end).map(str::to_string);
            }
        }
        let pat = format!("{name}=");
        if let Some(p) = tag_lower.find(&pat) {
            let start = p + pat.len();
            let rest = &tag_lower[start..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '>')
                .unwrap_or(rest.len());
            return tag_orig.get(start..start + end).map(str::to_string);
        }
        None
    }

    /// Build the favicon-service URL with the domain percent-encoded as a
    /// query value. Audit C20: the previous raw `format!` let a domain
    /// containing '&' or '=' inject extra query parameters into the request.
    fn favicon_url(domain: &str) -> String {
        let mut url = url::Url::parse("https://www.google.com/s2/favicons")
            .expect("static base URL always parses");
        url.query_pairs_mut()
            .append_pair("domain", domain)
            .append_pair("sz", "64");
        url.into()
    }

    /// Extract the fetchable host from a URI or bare string: strips
    /// scheme, path/query/fragment, port, and userinfo (@). The host is
    /// kept exactly as entered (www. is NOT stripped): origin probes must
    /// hit the host the entry actually points at — many sites serve no
    /// certificate on the apex.
    pub(crate) fn extract_domain(input: &str) -> String {
        let stripped = input
            .strip_prefix("https://")
            .or_else(|| input.strip_prefix("http://"))
            .unwrap_or(input);

        // Remove path, query, fragment, port, userinfo
        let host = stripped.split('/').next().unwrap_or(stripped);
        let host = host.split('?').next().unwrap_or(host);
        let host = host.rsplit('@').next().unwrap_or(host);
        let host = host.split(':').next().unwrap_or(host);

        host.to_lowercase()
    }

    // ── §4.8-1: sharing surfaces (People + join queue + activity) ──
    // All routes token-gated by the daemon's default-deny gate (none are
    // in TOKEN_EXEMPT_ACTIONS); mutating ones are listed in
    // COVER_MUTATION_ACTIONS so autosync ships the artifacts.

    /// Add a new cipher. Requires vault to be unlocked.
    pub async fn add_cipher(&self, payload: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let input: baluard_core::types::CipherInput =
            serde_json::from_str(payload).map_err(|e| format!("Invalid cipher input: {e}"))?;

        // S3-7c / 4.8: collection_id in the payload routes the create
        // straight into the collection dir (the member path — flat
        // creation refuses on granted members, so there is no
        // create-then-move window).
        let collection_id = match input.collection_id {
            Some(id) => Some(id),
            // Family-spaces §3 add-cipher defaults: on a family vault an
            // unfiled entry lands somewhere shareable instead of the
            // admin-only flat namespace. Logins and notes go to Shared;
            // sensitive types (cards, identities, bank accounts, licenses,
            // passports, SSH keys) stay admin-only by default. A member
            // (non-admin) cannot write flat at all, so their unfiled
            // create routes to their single Write-granted collection —
            // the per-person collection — and refuses when zero or
            // several qualify, asking them to pick explicitly. The gate
            // is the FLIPPED SHAPE, not is_space: pair Spaces are
            // unflipped (and can never flip), so their editors hold the
            // root key and must keep writing flat — an is_space gate
            // broke them with the guardian refusal (found by review).
            None if baluard_core::vault::space_meta::shape_flipped(&handle.path) => {
                let actor_role = baluard_core::vault::members::member_role_for_device(
                    &handle.path,
                    handle.device_id,
                );
                let is_admin = matches!(
                    actor_role,
                    Some(baluard_core::vault::members::MemberRole::Owner)
                        | Some(baluard_core::vault::members::MemberRole::Admin)
                );
                if is_admin {
                    match input.kind {
                        baluard_core::types::CipherKind::Login(_)
                        | baluard_core::types::CipherKind::SecureNote => handle
                            .get_settings()
                            .ok()
                            .and_then(|s| s.family_shared_collection),
                        _ => None,
                    }
                } else {
                    let member_id = actor_role.and_then(|_| {
                        baluard_core::vault::members::member_file_for_device(
                            &handle.path,
                            handle.device_id,
                        )
                        .map(|(_, row)| row.id)
                    });
                    let Some(member_id) = member_id else {
                        return Err("Join the vault before adding entries.".to_string());
                    };
                    let writable =
                        crate::domains::spaces::SpacesHandle::family_writable_collections(
                            handle, member_id,
                        )?;
                    match writable.as_slice() {
                        [only] => Some(*only),
                        [] => {
                            return Err(
                                "No collection is open for your edits. Ask a guardian to grant one, then file this entry there."
                                    .to_string(),
                            );
                        }
                        // Step 8c sugar: with several writables, the
                        // guardian-designated default wins when the
                        // member can still write it (it is in the
                        // writable set by construction here only if
                        // granted - check explicitly).
                        _ => match handle
                            .get_settings()
                            .ok()
                            .and_then(|s| s.default_add_collection)
                        {
                            Some(d) if writable.contains(&d) => Some(d),
                            _ => return Err(
                                "Several collections accept your edits. Pick one for this entry."
                                    .to_string(),
                            ),
                        },
                    }
                }
            }
            other => other,
        };
        let cipher_id = handle
            .ciphers_mut()
            .add_cipher_in_collection(&input, collection_id)
            .map_err(|e| format!("{e}"))?;
        self.0.audit_reporter.record_for_vault(
            &self.0.vault_path,
            handle.device_id,
            baluard_core::audit_client::AuditEventDraft {
                event_type: baluard_core::audit_client::event_types::ITEM_CREATED,
                phase: baluard_core::audit_client::EventPhase::Outcome,
                item_id: Some(cipher_id.to_string()),
                collection_id: collection_id.map(|id| id.to_string()),
                ..Default::default()
            },
        );
        let _ = handle.ciphers().rebuild_tag_index();

        Ok(cipher_id.to_string())
    }

    /// Update an existing cipher.
    pub async fn update_cipher(&self, payload: &str) -> Result<(), String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let mut update: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;

        let cipher_id = update["id"]
            .as_str()
            .ok_or("Missing 'id' field")?
            .parse::<uuid::Uuid>()
            .map_err(|e| format!("Invalid UUID: {e}"))?;

        // Get existing cipher to merge updates
        let existing = handle
            .ciphers()
            .get_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;
        let existing_cipher = match existing {
            baluard_core::vault::handle::CipherRead::Decrypted(c) => *c,
            _ => return Err("Cipher not found or vault locked".to_string()),
        };

        // serve_via_agent is sticky: clients that predate the agent
        // (mobile, older desktops) re-serialize kind.data without the key,
        // and serde's bool default would silently un-serve the key on
        // every edit. A payload that omits the key carries the stored
        // value forward; an explicit false still turns it off.
        if update["kind"]["type"] == "sshKey" {
            let carried = match &existing_cipher.kind {
                baluard_core::types::CipherKind::SshKey(d) => d.serve_via_agent,
                _ => false,
            };
            if let Some(data) = update
                .get_mut("kind")
                .and_then(|k| k.get_mut("data"))
                .and_then(|d| d.as_object_mut())
            {
                data.entry("serve_via_agent")
                    .or_insert(serde_json::Value::Bool(carried));
            }
        }

        // Build merged input from existing + updates (proper PATCH semantics)
        // Distinguishes "key absent" from "key present with null"
        // Login omission rules (ADR 0125 ruling): clients omit only what a
        // stripped read never showed them, so an omitted password salvages
        // into a Hidden field and an omitted seed inherits from the stored
        // cipher; an explicit empty string still clears.
        let mut new_custom_fields = match update.get("custom_fields") {
            Some(v) => serde_json::from_value::<Vec<baluard_core::types::CustomField>>(v.clone())
                .unwrap_or_else(|e| {
                    log::error!("custom_fields deser failed: {e}");
                    existing_cipher.custom_fields.clone()
                }),
            None => existing_cipher.custom_fields.clone(),
        };
        let new_kind = match update.get("kind") {
            None => existing_cipher.kind.clone(),
            Some(v) => {
                let mut parsed: baluard_core::types::CipherKind = serde_json::from_value(v.clone())
                    .map_err(|e| format!("kind payload invalid: {e}"))?;
                // A type swap here replaces the kind wholesale and drops
                // the old fields; conversion is ADR 0125's dedicated flow.
                if std::mem::discriminant(&parsed) != std::mem::discriminant(&existing_cipher.kind)
                {
                    return Err("kind type change is not allowed via update".to_string());
                }
                if let (
                    baluard_core::types::CipherKind::Login(new_login),
                    baluard_core::types::CipherKind::Login(old_login),
                ) = (&mut parsed, &existing_cipher.kind)
                {
                    // null is omission, not clear: absent or null keys
                    // salvage/inherit; only an explicit empty string clears
                    // (ADR 0125 salvage ruling).
                    let sent = |key: &str| {
                        v.get("data")
                            .and_then(|d| d.get(key))
                            .is_some_and(|x| !x.is_null())
                    };
                    if !sent("password")
                        && let Some(old_password) =
                            old_login.password.clone().filter(|p| !p.is_empty())
                    {
                        let name = baluard_core::vault::convert::unique_custom_field_name(
                            &new_custom_fields,
                            "Password",
                        );
                        new_custom_fields.push(baluard_core::types::CustomField {
                            name,
                            value: old_password,
                            field_type: baluard_core::types::CustomFieldType::Hidden,
                        });
                        new_login.password = None;
                    }
                    if !sent("totp_uri") && old_login.totp_uri.is_some() {
                        new_login.totp_uri = old_login.totp_uri.clone();
                    }
                }
                parsed
            }
        };
        let next_reprompt = update
            .get("reprompt")
            .and_then(|v| v.as_bool())
            .unwrap_or(existing_cipher.reprompt);
        if existing_cipher.reprompt && !next_reprompt && !self.0.reprompt_fresh() {
            return Err("Reprompt verification required to clear reprompt protection".into());
        }
        let input = baluard_core::types::CipherInput {
            name: update
                .get("name")
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_else(|| existing_cipher.name.clone()),
            folder_id: if update
                .get("folder_id")
                .map(|v| v.is_null())
                .unwrap_or(false)
            {
                None // explicit null clears folder
            } else {
                update
                    .get("folder_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<uuid::Uuid>().ok())
                    .or(existing_cipher.folder_id)
            },
            collection_id: None,
            kind: new_kind,
            favorite: update
                .get("favorite")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_cipher.favorite),
            reprompt: update
                .get("reprompt")
                .and_then(|v| v.as_bool())
                .unwrap_or(existing_cipher.reprompt),
            notes: if update.get("notes").map(|v| v.is_null()).unwrap_or(false) {
                None // explicit null clears notes
            } else {
                update
                    .get("notes")
                    .and_then(|v| v.as_str().map(String::from))
                    .or(existing_cipher.notes.clone())
            },
            custom_fields: new_custom_fields,
            created_at: Some(existing_cipher.created_at),
            password_history: existing_cipher.password_history.clone(),
            attachments: existing_cipher.attachments.clone(),
            archived: existing_cipher.archived,
            tags: match update.get("tags") {
                Some(v) => serde_json::from_value::<Vec<String>>(v.clone()).unwrap_or_else(|e| {
                    log::error!("tags deser failed: {e}");
                    existing_cipher.tags.clone()
                }),
                None => existing_cipher.tags.clone(),
            },
        };

        handle
            .ciphers_mut()
            .update_cipher(cipher_id, &input)
            .map_err(|e| format!("{e}"))?;
        self.0.audit_reporter.record_for_vault(
            &self.0.vault_path,
            handle.device_id,
            baluard_core::audit_client::AuditEventDraft {
                event_type: baluard_core::audit_client::event_types::ITEM_UPDATED,
                phase: baluard_core::audit_client::EventPhase::Outcome,
                item_id: Some(cipher_id.to_string()),
                ..Default::default()
            },
        );
        let _ = handle.ciphers().rebuild_tag_index();
        Ok(())
    }

    /// Convert an entry into another type (ADR 0125). The core planner
    /// refuses same-kind no-ops, signing-key sources, and passkey logins;
    /// mapped fields land on the new kind, discrete values park in
    /// Hidden/Text custom fields, and everything else appends to notes as
    /// a labeled block. The reply carries labels only, never values.
    pub async fn convert_cipher(&self, payload: &str) -> Result<String, String> {
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("invalid payload: {e}"))?;
        let id_str = parsed
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or("convert requires an entry id")?;
        let target_s = parsed
            .get("target")
            .and_then(|v| v.as_str())
            .ok_or("convert requires a target type")?;
        let target = baluard_core::vault::convert::ConversionTarget::parse(target_s)?;

        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        let existing = handle
            .ciphers()
            .get_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;
        let c = match existing {
            baluard_core::vault::handle::CipherRead::Decrypted(c) => *c,
            _ => return Err("Entry not found or vault locked".to_string()),
        };
        // G18 server-side: the desktop dialog challenges earlier; IPC and
        // CLI callers must not bypass the reprompt (peer-review ruling).
        if c.reprompt {
            return Err("Reprompt-protected entry: open Baluard to edit".to_string());
        }

        let date_label = chrono::Utc::now().format("%Y-%m-%d").to_string();
        let plan = baluard_core::vault::convert::plan_conversion(&c.kind, target, &date_label)
            .map_err(|r| r.message())?;

        // Moved field names stay unique against the entry's own fields, so
        // a like-named user field cannot collide with a parked value.
        let mut custom_fields = c.custom_fields.clone();
        for mut field in plan.custom_fields {
            field.name =
                baluard_core::vault::convert::unique_custom_field_name(&custom_fields, &field.name);
            custom_fields.push(field);
        }
        let input = baluard_core::types::CipherInput {
            name: c.name.clone(),
            folder_id: c.folder_id,
            // Collection membership is rows on the collections table, not a
            // cipher field; updates never touch it.
            collection_id: None,
            kind: plan.target_kind,
            favorite: c.favorite,
            reprompt: c.reprompt,
            notes: Some(baluard_core::vault::convert::append_notes(
                c.notes.as_deref().unwrap_or(""),
                &plan.notes_block,
            )),
            custom_fields,
            created_at: Some(c.created_at),
            password_history: c.password_history.clone(),
            attachments: c.attachments.clone(),
            archived: c.archived,
            tags: c.tags.clone(),
        };

        handle
            .ciphers_mut()
            .update_cipher(cipher_id, &input)
            .map_err(|e| format!("{e}"))?;
        let _ = handle.ciphers().rebuild_tag_index();
        let report = serde_json::json!({ "id": id_str, "target": target_s, "moves": plan.moves });
        Ok(report.to_string())
    }

    /// Clone a cipher by ID (duplicate with new UUID, empty history).
    /// Append a fill origin to a login cipher's URI list when absent
    /// (autofill "Autofill & save"). Returns true when the cipher changed,
    /// false when the URI already matched. The update payload is built from
    /// the decrypted cipher itself so no field can drop through a partial
    /// wire round-trip; the merge in `update_cipher` re-verifies the rest.
    /// Reprompt-protected entries are refused: background flows never
    /// touch what demands the master password (G18).
    pub async fn autofill_add_uri(&self, id_str: &str, uri: &str) -> Result<bool, String> {
        // Two lock sections: update_cipher takes the write guard, so this
        // must drop the read guard before calling it (holding both on the
        // same task is a self-deadlock). Between the snapshot and the
        // update a concurrent kind edit could be reverted by the stale
        // snapshot - the same exposure every client-side edit already
        // carries; kind replaces wholesale, so the snapshot must be whole.
        let payload = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".to_string());
            }
            let cipher_id =
                uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
            let existing = handle
                .ciphers()
                .get_cipher(cipher_id)
                .map_err(|e| format!("{e}"))?;
            let c = match existing {
                baluard_core::vault::handle::CipherRead::Decrypted(c) => *c,
                _ => return Err("Cipher not found or vault locked".to_string()),
            };
            if c.reprompt {
                return Err("Reprompt-protected entry: open Baluard to edit".to_string());
            }
            let mut kind = c.kind.clone();
            let baluard_core::types::CipherKind::Login(ref mut data) = kind else {
                return Err("Not a login entry".to_string());
            };
            if data.uris.iter().any(|u| u.uri == uri) {
                return Ok(false);
            }
            data.uris
                .push(baluard_core::types::LoginUri::new(uri.to_string()));
            // id + kind only: update_cipher PATCH-carries every omitted
            // field, so shipping the phase-1 snapshot's metadata would
            // clobber a concurrent editor's name/notes changes. The kind
            // stays whole-replacement (it must, to carry the new uri) -
            // that narrow race is accepted.
            serde_json::json!({
                "id": c.id.to_string(),
                "kind": serde_json::to_value(&kind)
                    .map_err(|e| format!("Serialize failed: {e}"))?,
            })
        };
        self.update_cipher(&payload.to_string()).await?;
        Ok(true)
    }

    pub async fn clone_cipher(&self, id_str: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        let new_id = handle
            .ciphers_mut()
            .clone_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;
        Ok(new_id.to_string())
    }

    /// Generate TOTP code for a cipher. Returns JSON {code, period_seconds, expires_at}.
    /// The otpauth URI (seed) is NEVER included in the response.
    pub async fn totp_code(&self, id_str: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        let cipher = handle
            .ciphers()
            .get_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;

        let cipher_ref = match cipher {
            baluard_core::vault::handle::CipherRead::Decrypted(c) => *c,
            baluard_core::vault::handle::CipherRead::Locked(_) => {
                return Err("Cipher is locked".into());
            }
        };

        // Extract totp_uri from the Login kind
        let totp_uri = match &cipher_ref.kind {
            baluard_core::types::CipherKind::Login(data) => data.totp_uri.as_deref(),
            _ => None,
        }
        .ok_or("No TOTP URI found for this cipher")?;

        let params = baluard_core::crypto::totp::parse_totp(totp_uri)
            .map_err(|e| format!("Invalid TOTP secret or URI: {e}"))?;

        let (code, period_seconds, expires_at) = baluard_core::crypto::totp::generate_totp(&params);

        // Return ONLY the code + metadata. Never the seed.
        serde_json::to_string(&serde_json::json!({
            "code": code,
            "period_seconds": period_seconds,
            "expires_at": expires_at,
        }))
        .map_err(|e| format!("{e}"))
    }

    // ── Folder CRUD ──

    /// List all folders.
    pub async fn list_folders(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;

        let folders = handle
            .ciphers()
            .list_folders()
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&folders).map_err(|e| format!("{e}"))
    }

    /// Create a folder. Payload: JSON {"name": "...", "parent_id": "..." (optional)}
    pub async fn create_folder(&self, payload: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        // Try JSON format first, fall back to plain name
        let (name, parent_id) = match serde_json::from_str::<serde_json::Value>(payload) {
            Ok(v) => (
                v["name"].as_str().unwrap_or(payload).to_string(),
                v["parent_id"]
                    .as_str()
                    .and_then(|s| uuid::Uuid::parse_str(s).ok()),
            ),
            Err(_) => (payload.to_string(), None),
        };

        let id = handle
            .ciphers_mut()
            .create_folder_with_parent(&name, parent_id)
            .map_err(|e| format!("{e}"))?;
        Ok(id.to_string())
    }

    /// Rename a folder. Payload: JSON {"id": "...", "name": "new name"}
    pub async fn rename_folder(&self, payload: &str) -> Result<(), String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let data: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let id_str = data["id"].as_str().ok_or("Missing 'id' field")?;
        let name = data["name"].as_str().ok_or("Missing 'name' field")?;
        let folder_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;

        handle
            .ciphers_mut()
            .rename_folder(folder_id, name)
            .map_err(|e| format!("{e}"))
    }

    /// Import ciphers from parsed data. Creates folders from folder_map, then batch-creates ciphers.
    pub async fn import_ciphers(
        &self,
        import_result: baluard_core::import::ImportResult,
    ) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }

        // Create folders and build name->id map
        let mut folder_id_map: std::collections::HashMap<String, uuid::Uuid> =
            std::collections::HashMap::new();
        for folder_name in import_result.folder_map.keys() {
            match handle.ciphers_mut().create_folder(folder_name) {
                Ok(id) => {
                    folder_id_map.insert(folder_name.clone(), id);
                }
                Err(_) => {
                    // Folder may already exist; try to find it
                    if let Ok(folders) = handle.ciphers().list_folders()
                        && let Some(existing) = folders.iter().find(|f| f.name == *folder_name)
                    {
                        folder_id_map.insert(folder_name.clone(), existing.id);
                    }
                }
            }
        }

        // Hierarchy path (baluard.vault): parents precede children in the
        // import result, so one pass creates the tree. Same-named siblings
        // already in the vault are reused, empty folders are kept, and a
        // failed folder is reported while its subtree is skipped.
        let mut tree_folder_ids: Vec<Option<uuid::Uuid>> = Vec::new();
        let mut folder_errors: Vec<String> = Vec::new();
        // Folders this import created, for duplicate-in-file reuse: the
        // `existing` snapshot predates the loop.
        let mut created_here: Vec<(String, Option<uuid::Uuid>, uuid::Uuid)> = Vec::new();
        if !import_result.folders.is_empty() {
            let existing = handle.ciphers().list_folders().unwrap_or_default();
            for f in &import_result.folders {
                // A failed parent's subtree is skipped, never re-rooted:
                // Some(p) with a None result means the parent died above.
                let parent = match f.parent {
                    None => None,
                    Some(p) => match tree_folder_ids.get(p).and_then(|o| *o) {
                        Some(pid) => Some(pid),
                        None => {
                            folder_errors.push(format!(
                                "folder '{}': skipped because its parent could not be created",
                                f.name
                            ));
                            tree_folder_ids.push(None);
                            continue;
                        }
                    },
                };
                let id = existing
                    .iter()
                    .find(|x| x.name == f.name && x.parent_id == parent)
                    .map(|x| x.id)
                    .or_else(|| {
                        created_here
                            .iter()
                            .find(|(n, p, _)| *n == f.name && *p == parent)
                            .map(|(_, _, id)| *id)
                    })
                    .or_else(|| {
                        handle
                            .ciphers_mut()
                            .create_folder_with_parent(&f.name, parent)
                            .map_err(|e| format!("folder '{}': {e}", f.name))
                            .ok()
                    });
                if let Some(id) = id {
                    created_here.push((f.name.clone(), parent, id));
                } else {
                    folder_errors.push(format!("folder '{}': could not be created", f.name));
                }
                tree_folder_ids.push(id);
            }
        }

        let total = import_result.ciphers.len();
        let mut created = 0usize;
        let mut errors = import_result.errors.clone();
        errors.append(&mut folder_errors);

        for (idx, mut cipher) in import_result.ciphers.into_iter().enumerate() {
            // Assign folder_id: the hierarchy path indexes the created tree,
            // the flat path scans the name map.
            if let Some(fi) = import_result.cipher_folders.get(idx).and_then(|o| *o) {
                cipher.folder_id = tree_folder_ids.get(fi).and_then(|o| *o);
            } else {
                let folder_name = import_result
                    .folder_map
                    .iter()
                    .find(|(_, indices)| indices.contains(&idx))
                    .map(|(name, _)| name.clone());
                if let Some(name) = folder_name {
                    cipher.folder_id = folder_id_map.get(&name).copied();
                }
            }

            match handle.ciphers_mut().add_cipher_batch(&cipher) {
                Ok(_) => created += 1,
                Err(e) => errors.push(format!("Cipher '{}': {e}", cipher.name)),
            }
        }

        // Batch adds skip the per-cipher index rebuild (O(N²) there);
        // one pass realigns it. Best-effort: the reader's staleness
        // guard (P5b, list_cipher_meta_full_with_skipped) self-heals
        // on the next read.
        if let Err(e) = handle.ciphers().rebuild_index() {
            log::warn!("[import] index rebuild failed (will self-heal): {e}");
        }

        let folders_created = if tree_folder_ids.is_empty() {
            folder_id_map.len()
        } else {
            tree_folder_ids.iter().flatten().count()
        };
        let response = serde_json::json!({
            "imported": created,
            "skipped": import_result.skipped + (total - created),
            "folders_created": folders_created,
            "errors": errors,
        });
        Ok(response.to_string())
    }

    /// Export all ciphers as BW-compatible JSON.
    /// Space policy (§6.5 allow_viewer_export, default false): export is
    /// Editor-and-above unless the Space opts its viewers in. Legacy
    /// founders (no member directory) pass. On a strict vault a None
    /// resolution REFUSES: member_role_for_device skips tombstoned rows,
    /// so a removed/reset member's still-open session would otherwise
    /// fall through the catch-all and export (review finding, S3-9).
    fn assert_export_allowed(&self, handle: &VaultHandle) -> Result<(), String> {
        if handle
            .get_settings()
            .map_err(|e| format!("{e}"))?
            .allow_viewer_export
        {
            return Ok(());
        }
        let members_dir = self
            .0
            .vault_path
            .join(baluard_core::vault::members::MEMBERS_DIR);
        if !members_dir.exists() {
            return Ok(()); // legacy personal vault: the founder exports
        }
        match baluard_core::vault::members::member_role_for_device(
            &self.0.vault_path,
            handle.device_id,
        ) {
            Some(baluard_core::vault::members::MemberRole::Viewer) => {
                Err("View-only access cannot export this vault's data.".into())
            }
            Some(_) => Ok(()),
            None => Err("This device can no longer export this vault's data.".into()),
        }
    }

    pub async fn export_bw_json(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        self.assert_export_allowed(handle)?;

        let metas = handle
            .ciphers()
            .list_cipher_meta_full()
            .map_err(|e| format!("{e}"))?;
        let reprompt_ok = self.0.reprompt_fresh();
        let mut ciphers = Vec::new();
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(c)) => {
                    if c.reprompt && !reprompt_ok {
                        return Err(
                            "Reprompt verification required to export reprompt-protected entries"
                                .into(),
                        );
                    }
                    ciphers.push(*c);
                }
                Ok(CipherRead::Locked(_)) => continue,
                Err(e) => log::warn!("[export] skipping {}: {e}", meta.id),
            }
        }

        // Get folders
        let folders = handle
            .ciphers()
            .list_folders()
            .map_err(|e| format!("{e}"))?;
        let folder_pairs: Vec<(uuid::Uuid, String)> =
            folders.into_iter().map(|f| (f.id, f.name)).collect();

        baluard_core::import::export::export_bw_json(&ciphers, &folder_pairs)
    }

    /// Export all ciphers as BW-compatible CSV (logins only).
    pub async fn export_bw_csv(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        self.assert_export_allowed(handle)?;

        let metas = handle
            .ciphers()
            .list_cipher_meta_full()
            .map_err(|e| format!("{e}"))?;
        let reprompt_ok = self.0.reprompt_fresh();
        let mut ciphers = Vec::new();
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(c)) => {
                    if c.reprompt && !reprompt_ok {
                        return Err(
                            "Reprompt verification required to export reprompt-protected entries"
                                .into(),
                        );
                    }
                    ciphers.push(*c);
                }
                Ok(CipherRead::Locked(_)) => continue,
                Err(e) => log::warn!("[export] skipping {}: {e}", meta.id),
            }
        }

        baluard_core::import::export::export_bw_csv(&ciphers)
    }

    /// Export the whole vault as a Baluard backup (baluard.vault v1):
    /// full-fidelity JSON in Baluard's own domain model — folders with
    /// hierarchy, tags, re-prompt flags, history and passkey private keys
    /// all survive a roundtrip. Returned string is UNENCRYPTED.
    pub async fn export_backup_json(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        self.assert_export_allowed(handle)?;

        let metas = handle
            .ciphers()
            .list_cipher_meta_full()
            .map_err(|e| format!("{e}"))?;
        let reprompt_ok = self.0.reprompt_fresh();
        let mut ciphers = Vec::new();
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(c)) => {
                    if c.reprompt && !reprompt_ok {
                        return Err(
                            "Reprompt verification required to export reprompt-protected entries"
                                .into(),
                        );
                    }
                    ciphers.push(*c);
                }
                Ok(CipherRead::Locked(_)) => continue,
                Err(e) => log::warn!("[export] skipping {}: {e}", meta.id),
            }
        }

        let folders = handle
            .ciphers()
            .list_folders()
            .map_err(|e| format!("{e}"))?;
        let folder_tuples: Vec<(uuid::Uuid, String, Option<uuid::Uuid>, Option<String>)> = folders
            .into_iter()
            .map(|f| (f.id, f.name, f.parent_id, f.icon))
            .collect();

        baluard_core::import::baluard_json::export_backup(
            &ciphers,
            &folder_tuples,
            None,
            env!("CARGO_PKG_VERSION"),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
        )
    }

    /// Encrypted backup (docs/adr/0099-encrypted-backup.md §7–§8): the same v1
    /// payload inside the passphrase-protected container. The file key
    /// derives ONLY from the passphrase — no vault key material enters the
    /// file — so the result is vault-independent and any Baluard vault can
    /// re-import it under its own keys. Auto-verifies in memory before
    /// returning (re-derives from the passphrase string, so a normalization
    /// bug cannot hide) and yields the entry count for the "checked" toast.
    pub async fn export_backup_encrypted(
        &self,
        passphrase: &str,
    ) -> Result<(Vec<u8>, u32), String> {
        use baluard_core::import::backup_container;
        if passphrase.len() < 8 {
            return Err("Use at least 8 characters for the backup passphrase".to_string());
        }
        // The plaintext JSON holds every secret in the vault: it lives only
        // in zeroized buffers, and the Argon2id + AES work runs on the
        // blocking pool like the unlock path (spawn_blocking per D5).
        let payload = Zeroizing::new(self.export_backup_json().await?);
        let pw = Zeroizing::new(passphrase.to_string());
        tokio::task::spawn_blocking(move || {
            let container =
                backup_container::encrypt(payload.as_bytes(), &pw).map_err(|e| e.to_string())?;
            backup_container::verify(&container, &pw, payload.as_bytes())
                .map_err(|e| e.to_string())?;
            // The manifest count feeds the "Backup checked" toast. A payload
            // that cannot be parsed is an internal bug, never a silent 0.
            let entries = serde_json::from_str::<serde_json::Value>(&payload)
                .map_err(|e| format!("backup manifest unreadable: {e}"))?;
            let entries = entries["manifest"]["cipher_count"]
                .as_u64()
                .ok_or_else(|| "backup manifest unreadable".to_string())?
                as u32;
            Ok((container, entries))
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// Decrypt + import an encrypted backup. Wrong passphrase and corruption
    /// are one error by design ("wrong password or damaged file") and reach
    /// the user as a route error, never a skipped-entry summary.
    pub async fn import_backup_encrypted(
        &self,
        passphrase: &str,
        container: &[u8],
    ) -> Result<String, String> {
        use baluard_core::import::backup_container;
        // Argon2id + AES run on the blocking pool (spawn_blocking per D5);
        // the decrypted plaintext stays in its zeroized buffer and is
        // borrowed as &str, never copied out.
        let pw = Zeroizing::new(passphrase.to_string());
        let owned = container.to_vec();
        let payload = tokio::task::spawn_blocking(move || {
            backup_container::decrypt(&owned, &pw).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??;
        let text = std::str::from_utf8(&payload)
            .map_err(|_| backup_container::ContainerError::Damaged.to_string())?;
        let backup = baluard_core::import::baluard_json::parse_backup(text)?;
        self.import_ciphers(baluard_core::import::baluard_json::backup_to_import(backup))
            .await
    }

    /// Delete a folder. Unassigns all ciphers in that folder.
    pub async fn delete_folder(&self, id_str: &str) -> Result<(), String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }

        let folder_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        handle
            .ciphers_mut()
            .delete_folder(folder_id)
            .map_err(|e| format!("{e}"))
    }

    // ── Tag operations ──

    pub async fn list_tags(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let tags = handle.ciphers().list_tags().map_err(|e| format!("{e}"))?;
        serde_json::to_string(&tags).map_err(|e| format!("{e}"))
    }

    pub async fn create_tag(&self, name: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .ciphers_mut()
            .create_tag(name)
            .map_err(|e| format!("{e}"))?;
        Ok(name.to_string())
    }

    pub async fn rename_tag(&self, payload: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let data: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let old = data["old"].as_str().ok_or("Missing 'old' field")?;
        let new = data["new"].as_str().ok_or("Missing 'new' field")?;
        handle
            .ciphers_mut()
            .rename_tag(old, new)
            .map_err(|e| format!("{e}"))?;
        Ok(())
    }

    pub async fn delete_tag(&self, name: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let count = handle
            .ciphers_mut()
            .delete_tag(name)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&serde_json::json!({"updated": count})).map_err(|e| format!("{e}"))
    }

    pub async fn rebuild_tag_index(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .ciphers()
            .rebuild_tag_index()
            .map_err(|e| format!("{e}"))?;
        let tags = handle.ciphers().list_tags().map_err(|e| format!("{e}"))?;
        serde_json::to_string(&serde_json::json!({"tags": tags.len()})).map_err(|e| format!("{e}"))
    }

    /// Delete a cipher by ID. Uses write lock for filesystem mutation.
    pub async fn delete_cipher(&self, id_str: &str) -> Result<(), String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;

        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;

        handle
            .ciphers()
            .delete_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;
        self.0.audit_reporter.record_for_vault(
            &self.0.vault_path,
            handle.device_id,
            baluard_core::audit_client::AuditEventDraft {
                event_type: baluard_core::audit_client::event_types::ITEM_DELETED,
                phase: baluard_core::audit_client::EventPhase::Outcome,
                item_id: Some(cipher_id.to_string()),
                ..Default::default()
            },
        );
        Ok(())
    }

    /// List all trash cipher IDs.
    pub async fn list_trash_ids(&self) -> Result<Vec<String>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        let ids = handle
            .ciphers()
            .list_trash_ids()
            .map_err(|e| format!("{e}"))?;
        Ok(ids.iter().map(|id| id.to_string()).collect())
    }

    /// List cipher metadata for entries that have a TOTP seed (hub card).
    /// Archived entries are excluded: archive hides from lists and search.
    pub async fn list_totp_meta(&self) -> Result<Vec<baluard_core::types::CipherMeta>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        let metas = handle
            .ciphers()
            .list_cipher_meta()
            .map_err(|e| format!("{e}"))?;
        let mut out = Vec::new();
        for meta in &metas {
            match handle.ciphers().get_cipher(meta.id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    if let baluard_core::types::CipherKind::Login(ref data) = c.kind
                        && data.totp_uri.as_deref().is_some_and(|u| !u.is_empty())
                    {
                        out.push(meta.clone());
                    }
                }
                _ => continue,
            }
        }
        Ok(out)
    }

    /// List trashed cipher metadata (Trash view).
    pub async fn list_trash_meta(&self) -> Result<Vec<baluard_core::types::CipherMeta>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        // §4.8-5: trash rows carry their origin collection so the
        // trash view can badge entries correctly.
        let entries = handle
            .ciphers()
            .list_trash_entries()
            .map_err(|e| format!("{e}"))?;
        let mut metas = Vec::with_capacity(entries.len());
        for (id, collection_id) in &entries {
            match handle.ciphers().get_cipher(*id) {
                Ok(CipherRead::Decrypted(ref c)) => {
                    let username = match &c.kind {
                        baluard_core::types::CipherKind::Login(data) => data.username.clone(),
                        _ => None,
                    };
                    let expires_at = match &c.kind {
                        baluard_core::types::CipherKind::SigningKey(data) => data.expires_at,
                        _ => None,
                    };
                    metas.push(baluard_core::types::CipherMeta {
                        id: c.id,
                        name: c.name.clone(),
                        folder_id: c.folder_id,
                        cipher_type: c.kind.cipher_type(),
                        favorite: c.favorite,
                        reprompt: c.reprompt,
                        username,
                        tier: c.tier,
                        key_epoch: c.key_epoch,
                        update_seq: c.update_seq,
                        updated_at: c.updated_at,
                        archived: c.archived,
                        tags: c.tags.clone(),
                        collection_id: *collection_id,
                        expires_at,
                    });
                }
                _ => continue, // undecryptable trash blob: skip
            }
        }
        Ok(metas)
    }

    /// Restore a cipher by ID.
    pub async fn restore_cipher(&self, id_str: &str) -> Result<(), String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        handle
            .ciphers()
            .restore_cipher(cipher_id)
            .map_err(|e| format!("{e}"))?;
        self.0.audit_reporter.record_for_vault(
            &self.0.vault_path,
            handle.device_id,
            baluard_core::audit_client::AuditEventDraft {
                event_type: baluard_core::audit_client::event_types::ITEM_RESTORED,
                phase: baluard_core::audit_client::EventPhase::Outcome,
                item_id: Some(cipher_id.to_string()),
                ..Default::default()
            },
        );
        Ok(())
    }

    /// Purge trash older than configurable days.
    pub async fn purge_old_trash(&self, days: u32) -> Result<usize, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        handle
            .ciphers()
            .purge_old_trash(days)
            .map_err(|e| format!("{e}"))
    }

    /// vault.empty: recovery-phrase-gated fresh start. Removes every entry
    /// (live, archived, trashed) plus folders and the tag store; semantic
    /// meta (settings, devices, collections) survives. With
    /// `rewrite_history`, squash main into one signed orphan, reset the
    /// gossip notes channel, and force-push both. Payload:
    /// `{ "phrase": "...", "rewrite_history": bool }`. Serialized
    /// against the autosync cycle: the wipe's deletions are exactly what
    /// nudges the debounce, and the squash-to-push window is a divergence
    /// window.
    pub async fn vault_empty(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let phrase = match v["phrase"].as_str() {
            Some(p) => p.to_string(),
            None => return Err("missing phrase".to_string()),
        };
        let rewrite = v["rewrite_history"].as_bool().unwrap_or(false);

        let out = self.vault_empty_inner(&phrase, rewrite).await;
        use zeroize::Zeroize;
        let mut phrase = phrase;
        phrase.zeroize();
        out
    }

    async fn vault_empty_inner(&self, phrase: &str, rewrite: bool) -> Result<String, String> {
        // Rewriting or pushing while a cleanup is pending would
        // republish stale blob copies; resolve first.
        self.0.autosync.ensure_line_synced().await?;
        use baluard_core::sync::engine::SyncEngine;

        // Phrase proof reads meta/ only; run it BEFORE the cycle lock so a
        // wrong phrase never blocks a running cycle. The closure owns and
        // zeroizes its copy.
        {
            let vault_path = self.0.vault_path.clone();
            let mut phrase = phrase.to_string();
            let verified = tokio::task::spawn_blocking(move || {
                let r =
                    baluard_core::vault::recovery_kit::verify_recovery_phrase(&vault_path, &phrase)
                        .map_err(|e| e.to_string());
                use zeroize::Zeroize;
                phrase.zeroize();
                r
            })
            .await
            .map_err(|e| format!("phrase verify task: {e}"))?;
            // Sentinel prefix: the route burns a rate-limit attempt ONLY
            // for these; post-wipe failures (push, timeouts) must never
            // lock vault.unlock.
            verified.map_err(|e| format!("phrase rejected: {e}"))?;
        }

        let _cycle_guard = self.0.autosync.cycle_lock_guard().await;

        let report = {
            let mut guard = self.0.inner.write().await;
            let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
            handle
                .ciphers()
                .empty_entries()
                .map_err(|e| e.to_string())?
        };

        let device_id = {
            let guard = self.0.inner.read().await;
            guard
                .as_ref()
                .map(|h| h.device_id.to_string())
                .unwrap_or_default()
        };
        let devkey_seal = self.0.devkey_seal().await;
        let vault_path = self.0.vault_path.clone();

        // Generous ceiling: squash + force-push of a large repo is the
        // biggest git op this surface runs (SYNC_OP_TIMEOUT targets cycles).
        let sync_budget = std::time::Duration::from_secs(600);

        let (root_oid, note, pushed) = tokio::time::timeout(
            sync_budget,
            tokio::task::spawn_blocking(move || -> Result<(String, String, bool), String> {
                let engine = SyncEngine::new(&vault_path, &device_id, devkey_seal.as_deref());
                let Ok(repo) = engine.open_repo() else {
                    // Never-synced vault: entries are gone locally, and
                    // there is nothing to publish or rewrite.
                    return Ok((
                        String::new(),
                        "no git repository; entries removed locally".to_string(),
                        false,
                    ));
                };
                let has_origin = repo.find_remote("origin").is_ok();
                if rewrite {
                    let (root, gossip) = engine
                        .rewrite_history_squash(&repo)
                        .map_err(|e| e.to_string())?;
                    if !has_origin {
                        // Still prune: local gc is the only erasure this
                        // case has.
                        let prune = Self::run_local_gc(&vault_path);
                        return Ok((
                            root.to_string(),
                            match prune {
                                None => "no git remote; history rewritten locally".to_string(),
                                Some(cmd) => {
                                    format!("no git remote; history rewritten locally; local prune not run, run: {cmd}")
                                }
                            },
                            false,
                        ));
                    }
                    engine
                        .push_rewritten(&repo, "origin", root, gossip)
                        .map_err(|e| {
                            format!(
                                "{}\nNothing was rewritten yet: local refs still sit on the old lineage; re-run `baluard vault empty --rewrite-history` to retry the push, or re-point sync at a fresh repo.",
                                baluard_core::sync::credentials::format_sync_error(&e)
                            )
                        })?;
                    // Under the cycle lock: `git gc --prune=now` racing an
                    // announce that wrote an object but has not yet updated
                    // its ref would corrupt the repo.
                    let prune = Self::run_local_gc(&vault_path);
                    Ok((
                        root.to_string(),
                        match prune {
                            None => String::new(),
                            Some(cmd) => format!("local prune not run, run: {cmd}"),
                        },
                        true,
                    ))
                } else {
                    let status = engine.status(&repo).map_err(|e| e.to_string())?;
                    if status.is_dirty() {
                        engine.commit_all(&repo, "").map_err(|e| e.to_string())?;
                    }
                    if !has_origin {
                        return Ok((
                            String::new(),
                            "no git remote; changes committed locally".to_string(),
                            false,
                        ));
                    }
                    match engine.push(&repo, "origin") {
                        Ok(()) => Ok((String::new(), String::new(), true)),
                        Err(e) => Ok((
                            String::new(),
                            format!(
                                "push pending: {}",
                                baluard_core::sync::credentials::format_sync_error(&e)
                            ),
                            false,
                        )),
                    }
                }
            }),
        )
        .await
        .map_err(|_| "empty sync timed out".to_string())?
        .map_err(|e| format!("empty sync task: {e}"))??;

        Ok(serde_json::json!({
            "entries": report.entries,
            "folders": report.folders,
            "tags": report.tags,
            "rewritten": rewrite,
            "root": root_oid,
            "pushed": pushed,
            "note": note,
        })
        .to_string())
    }

    /// Local old-object prune after a rewrite (libgit2 cannot gc). Runs
    /// inside the autosync cycle lock: `git gc --prune=now` racing an
    /// announce that has written an object but not yet updated its ref
    /// would corrupt the repo. Returns the manual command when git is
    /// missing or a step fails.
    fn run_local_gc(vault_path: &std::path::Path) -> Option<String> {
        let run = |args: &[&str]| -> bool {
            std::process::Command::new("git")
                .current_dir(vault_path)
                .args(args)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if run(&["reflog", "expire", "--expire=now", "--all"])
            && run(&["gc", "--prune=now", "--quiet"])
        {
            None
        } else {
            Some("git reflog expire --expire=now --all && git gc --prune=now".to_string())
        }
    }

    /// Archive a cipher (hide from main list).
    pub async fn archive_cipher(&self, id_str: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        handle
            .ciphers_mut()
            .archive_cipher(cipher_id)
            .map_err(|e| format!("{e}"))
    }

    /// Unarchive a cipher (restore to main list).
    pub async fn unarchive_cipher(&self, id_str: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        let cipher_id = uuid::Uuid::parse_str(id_str).map_err(|e| format!("Invalid UUID: {e}"))?;
        handle
            .ciphers_mut()
            .unarchive_cipher(cipher_id)
            .map_err(|e| format!("{e}"))
    }

    /// List archived cipher metadata.
    pub async fn list_archived_meta(&self) -> Result<Vec<baluard_core::types::CipherMeta>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        handle
            .ciphers()
            .list_archived_meta()
            .map_err(|e| format!("{e}"))
    }

    /// Phase 2b: rebuild `meta/index.enc` after a conflict resolution wrote
    /// cipher files directly via SyncEngine (bypassing VaultHandle's
    /// add/update/delete hooks that normally rebuild it). Without this, a
    /// keep_both clone (new cipher_id never indexed) is invisible in
    /// vault.list until an unrelated edit triggers a rebuild. Best-effort:
    /// a rebuild failure is logged, not fatal (the index is a cache; it
    /// self-heals on the next VaultHandle mutation).
    pub async fn rebuild_cipher_index(&self) {
        let guard = self.0.inner.read().await;
        if let Some(handle) = guard.as_ref()
            && let Err(e) = handle.ciphers().rebuild_index()
        {
            log::warn!("[conflict] index rebuild failed (will self-heal): {e}");
        }
    }

    /// Upload attachment to a cipher.
    /// Payload: { cipher_id, filename, data_base64 }
    pub async fn attach_upload(&self, payload: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let cipher_id: uuid::Uuid = req["cipher_id"]
            .as_str()
            .ok_or("missing cipher_id")?
            .parse()
            .map_err(|e| format!("invalid cipher_id: {e}"))?;
        let filename = req["filename"].as_str().ok_or("missing filename")?;
        // Own the base64 buffer so it can be zeroized: the decoded
        // plaintext is zeroized below (M8), but the b64 string itself
        // would otherwise survive in heap inside the parsed payload.
        let mut data_b64 = req["data_base64"]
            .as_str()
            .ok_or("missing data_base64")?
            .to_string();
        let mut plaintext = base64::engine::general_purpose::STANDARD
            .decode(data_b64.as_bytes())
            .map_err(|e| format!("base64 decode: {e}"))?;
        data_b64.zeroize();

        if plaintext.len() > baluard_core::vault::attachment::MAX_ATTACHMENT_SIZE {
            return Err(format!(
                "File too large: {} bytes (max 1.9MB)",
                plaintext.len()
            ));
        }

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        // Get cipher to find its item key and existing attachments
        let cipher = match handle.ciphers().get_cipher(cipher_id) {
            Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => *c,
            _ => return Err("Cipher not found or vault locked".into()),
        };

        // Derive item key
        // Domain-aware: a collection-resident entry keys from the
        // collection key; derive_item_key would panic without an SGK.
        let item_key = handle
            .ciphers()
            .resolve_cipher_item_key(cipher_id, cipher.key_epoch)
            .map_err(|e| e.to_string())?;

        // Generate attachment ID
        let attach_id = uuid::Uuid::new_v4().to_string();
        let attach_uuid: uuid::Uuid = attach_id
            .parse()
            .map_err(|e| format!("generated id not a uuid: {e}"))?;

        // Encrypt (audit C4: tier-padded + AAD-bound to vault/cipher/attachment)
        let encrypted = baluard_core::vault::attachment::encrypt_attachment(
            handle.vault_id,
            cipher_id,
            attach_uuid,
            item_key.as_bytes(),
            &plaintext,
            cipher.key_epoch,
            cipher.update_seq,
        )
        .map_err(|e| format!("{e}"))?;

        // M8 fix: capture size before zeroize
        let plaintext_size = plaintext.len() as u64;
        let encrypted_size = encrypted.len() as u64;

        // Zeroize plaintext after encryption
        plaintext.zeroize();

        // Create attachment directory
        let attach_dir = handle
            .path
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments");
        std::fs::create_dir_all(&attach_dir).map_err(|e| format!("mkdir: {e}"))?;

        // Write encrypted file (owner-only from the first byte; audit C17)
        let attach_path = attach_dir.join(format!("{}.enc", attach_id));
        baluard_core::secret_file::write_secret_file(&attach_path, &encrypted)
            .map_err(|e| format!("write: {e}"))?;

        // Update cipher metadata with new attachment
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let meta = baluard_core::vault::attachment::AttachmentMeta {
            id: attach_id.clone(),
            filename: filename.to_string(),
            size: plaintext_size,
            encrypted_size,
            mime_type: baluard_core::vault::attachment::detect_mime(filename),
            created_at: now,
            blob_sha256: baluard_core::vault::attachment::blob_sha256(&encrypted),
        };

        let mut attachments = cipher.attachments.clone();
        attachments.push(meta);

        // Update cipher with new attachments list
        let input = baluard_core::types::CipherInput {
            name: cipher.name.clone(),
            folder_id: cipher.folder_id,
            collection_id: None,
            kind: cipher.kind.clone(),
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            notes: cipher.notes.clone(),
            custom_fields: cipher.custom_fields.clone(),
            created_at: Some(cipher.created_at),
            password_history: cipher.password_history.clone(),
            attachments,
            archived: cipher.archived,
            tags: cipher.tags.clone(),
        };
        handle
            .ciphers_mut()
            .update_cipher(cipher_id, &input)
            .map_err(|e| {
                // Clean up orphaned encrypted file on update failure
                let _ = std::fs::remove_file(&attach_path);
                format!("{e}")
            })?;

        Ok(serde_json::json!({"id": attach_id, "filename": filename}).to_string())
    }

    /// Download attachment from a cipher.
    /// Payload: { cipher_id, attachment_id }
    pub async fn attach_download(&self, payload: &str) -> Result<String, String> {
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let cipher_id: uuid::Uuid = req["cipher_id"]
            .as_str()
            .ok_or("missing cipher_id")?
            .parse()
            .map_err(|e| format!("invalid cipher_id: {e}"))?;
        let attach_id = req["attachment_id"]
            .as_str()
            .ok_or("missing attachment_id")?;
        // Validate before any path use: the id later joins a filesystem
        // path, and synced cipher meta is member-writable data.
        let _attach_uuid: uuid::Uuid = attach_id
            .parse()
            .map_err(|e| format!("invalid attachment_id: {e}"))?;

        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        let cipher = match handle.ciphers().get_cipher(cipher_id) {
            Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => *c,
            _ => return Err("Cipher not found or vault locked".into()),
        };

        // Verify attachment exists in metadata
        let meta = cipher
            .attachments
            .iter()
            .find(|a| a.id == attach_id)
            .ok_or("Attachment not found")?;

        // Domain-aware: a collection-resident entry keys from the
        // collection key; derive_item_key would panic without an SGK.
        let item_key = handle
            .ciphers()
            .resolve_cipher_item_key(cipher_id, cipher.key_epoch)
            .map_err(|e| e.to_string())?;

        let attach_path = handle
            .path
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments")
            .join(format!("{}.enc", attach_id));
        // Captured before the read guard can drop (the line-fetch path
        // below awaits network work outside the lock).
        let vault_id = handle.vault_id;

        let encrypted: Vec<u8> = if attach_path.symlink_metadata().is_ok() {
            // Vault contents arrive over git: refuse non-regular files
            // (symlinks) and bound the read, mirroring the backup
            // container guards. A git-supplied symlink at this path would
            // otherwise read /dev/zero or a huge file into memory.
            let attach_stat =
                std::fs::symlink_metadata(&attach_path).map_err(|e| format!("read: {e}"))?;
            if !attach_stat.is_file() {
                return Err("Attachment is not a regular file".into());
            }
            const MAX_ATTACHMENT_READ: u64 = 4 * 1024 * 1024;
            if attach_stat.len() > MAX_ATTACHMENT_READ {
                return Err("Attachment exceeds the size limit".into());
            }
            std::fs::read(&attach_path).map_err(|e| format!("read: {e}"))?
        } else {
            // Off-main transport (design: attachment-storage): new blobs
            // ride the attachments line, not the git tree, so a fresh
            // clone or wiped worktree materializes them on demand. Legacy
            // pre-line blobs have no pin and live on main — a missing
            // file there is a real loss, not a pending sync.
            if meta.blob_sha256.is_empty() {
                return Err("Attachment file is missing on this device".into());
            }
            let vault_path = handle.path.clone();
            let device_id = handle.device_id.to_string();
            let devkey_seal = handle.devkey_seal();
            let pin = meta.blob_sha256.clone();
            drop(guard);
            let fetched = tokio::task::spawn_blocking(
                move || -> Result<Option<Vec<u8>>, baluard_core::error::BaluardError> {
                    let engine = baluard_core::sync::engine::SyncEngine::new(
                        &vault_path,
                        &device_id,
                        devkey_seal.as_deref(),
                    );
                    let repo = engine.open_repo()?;
                    engine.fetch_attachment_blob(&repo, "origin", &pin)
                },
            )
            .await
            .map_err(|e| format!("attachment fetch task: {e}"))?
            .map_err(|e| e.to_string())?;
            let Some(bytes) = fetched else {
                return Err("Attachment has not finished syncing to this device yet".into());
            };
            // Materialize for next time (owner-only), then serve from
            // memory.
            if let Some(parent) = attach_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            baluard_core::secret_file::write_secret_file(&attach_path, &bytes)
                .map_err(|e| format!("write: {e}"))?;
            bytes
        };
        let attach_uuid: uuid::Uuid = attach_id
            .parse()
            .map_err(|e| format!("invalid attachment_id: {e}"))?;
        let mut plaintext = baluard_core::vault::attachment::decrypt_attachment(
            vault_id,
            cipher_id,
            attach_uuid,
            item_key.as_bytes(),
            &encrypted,
        )
        .map_err(|e| format!("{e}"))?;

        let result = serde_json::json!({
            "filename": meta.filename,
            "mime_type": meta.mime_type,
            "size": meta.size,
            "data_base64": base64::engine::general_purpose::STANDARD.encode(&plaintext),
        })
        .to_string();

        // Zeroize plaintext after encoding
        plaintext.zeroize();

        Ok(result)
    }

    /// Delete attachment from a cipher.
    /// Payload: { cipher_id, attachment_id }
    pub async fn attach_delete(&self, payload: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let req: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let cipher_id: uuid::Uuid = req["cipher_id"]
            .as_str()
            .ok_or("missing cipher_id")?
            .parse()
            .map_err(|e| format!("invalid cipher_id: {e}"))?;
        let attach_id = req["attachment_id"]
            .as_str()
            .ok_or("missing attachment_id")?;
        // Parse before any path use: the attachments metadata is
        // member-writable synced data, so a crafted id must never reach a
        // path join (same gate as attach_download).
        let attach_uuid: uuid::Uuid = attach_id
            .parse()
            .map_err(|_| "invalid attachment_id".to_string())?;
        let attach_id = attach_uuid.to_string();

        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;

        if !handle.is_unlocked() {
            return Err("Vault is locked".into());
        }

        let cipher = match handle.ciphers().get_cipher(cipher_id) {
            Ok(baluard_core::vault::handle::CipherRead::Decrypted(c)) => *c,
            _ => return Err("Cipher not found or vault locked".into()),
        };

        // Remove from attachments list
        let mut attachments = cipher.attachments.clone();
        let idx = attachments
            .iter()
            .position(|a| a.id == attach_id)
            .ok_or("Attachment not found")?;
        attachments.remove(idx);

        // Update cipher FIRST, then delete the file: a failed update must
        // not leave metadata pointing at a missing file. An orphaned file
        // (delete failed after a successful update) rides the trash purge.
        let attach_path = handle
            .path
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments")
            .join(format!("{}.enc", attach_id));

        // Update cipher
        let input = baluard_core::types::CipherInput {
            name: cipher.name.clone(),
            folder_id: cipher.folder_id,
            collection_id: None,
            kind: cipher.kind.clone(),
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            notes: cipher.notes.clone(),
            custom_fields: cipher.custom_fields.clone(),
            created_at: Some(cipher.created_at),
            password_history: cipher.password_history.clone(),
            attachments,
            archived: cipher.archived,
            tags: cipher.tags.clone(),
        };
        handle
            .ciphers_mut()
            .update_cipher(cipher_id, &input)
            .map_err(|e| format!("{e}"))?;

        if attach_path.exists() {
            // Metadata already removed: a failed delete must not turn the
            // operation into a reported error (a retry would find no
            // attachment). The orphan rides cleanup.
            if let Err(e) = std::fs::remove_file(&attach_path) {
                log::warn!("[state] attachment file left behind: {e}");
            }
        }

        Ok(serde_json::json!({"deleted": true}).to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Audit C20: a domain containing '&' must not inject extra query
    /// parameters into the favicon-service URL.
    #[test]
    fn favicon_url_escapes_ampersand_domain() {
        let url = CiphersHandle::favicon_url("evil.com&sz=64");
        let parsed = url::Url::parse(&url).expect("built URL parses");
        let mut pairs = parsed.query_pairs();
        assert_eq!(
            pairs.next(),
            Some(("domain".into(), "evil.com&sz=64".into()))
        );
        assert_eq!(pairs.next(), Some(("sz".into(), "64".into())));
        assert_eq!(pairs.next(), None);
    }

    #[test]
    fn favicon_url_plain_domain_unescaped_happy_path() {
        let url = CiphersHandle::favicon_url("example.com");
        assert_eq!(
            url,
            "https://www.google.com/s2/favicons?domain=example.com&sz=64"
        );
    }

    /// SSRF guard: internal addresses must never be contactable, in any
    /// notation (decimal, IPv4-mapped IPv6, bracketed literals).
    #[test]
    fn ip_blocklist_refuses_internal_ranges() {
        let blocked = [
            "0.0.0.0",
            "10.1.2.3",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:192.168.1.1",
        ];
        for s in blocked {
            let ip: std::net::IpAddr = s.parse().expect("test ip parses");
            assert!(
                CiphersHandle::ip_is_blocklisted(ip),
                "{s} must be blocklisted"
            );
        }
        let public = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700::1111"];
        for s in public {
            let ip: std::net::IpAddr = s.parse().expect("test ip parses");
            assert!(
                !CiphersHandle::ip_is_blocklisted(ip),
                "{s} must NOT be blocklisted"
            );
        }
    }

    /// Plain-name guard: LAN hostnames, localhost, and internal IP
    /// literals are refused before any DNS or HTTP work. Real domains and
    /// public IP literals pass.
    #[test]
    fn host_fetchable_str_rejects_internal_names() {
        let refused = [
            "localhost",
            "LOCALHOST",
            "localhost.",
            "myserver",
            "127.0.0.1",
            "192.168.1.1",
            "10.0.0.1",
            "[::1]",
            "::ffff:127.0.0.1",
            "",
        ];
        for h in refused {
            assert!(!CiphersHandle::host_fetchable_str(h), "{h} must be refused");
        }
        let allowed = ["example.com", "sub.example.co.uk", "1.1.1.1"];
        for h in allowed {
            assert!(CiphersHandle::host_fetchable_str(h), "{h} must be allowed");
        }
    }

    /// Probe order is part of the design: ico, then png, then jpg.
    #[test]
    fn static_icon_paths_ordered() {
        assert_eq!(
            CiphersHandle::STATIC_ICON_PATHS,
            ["/favicon.ico", "/favicon.png", "/favicon.jpg"]
        );
    }

    /// The <link> scan finds icon rels in document order, separates
    /// apple-touch variants, reads hrefs from the original text (case
    /// preserved), resolves nothing here (that is the caller's job), and
    /// ignores non-icon links and tags without hrefs.
    #[test]
    fn icon_hrefs_extracts_icon_links_best_first() {
        let html = concat!(
            "<head>",
            "<link rel=\"stylesheet\" href=\"style.css\">",
            "<link rel=\"apple-touch-icon\" sizes=\"180x180\"",
            " href=\"https://cdn.example.com/apple.png\">",
            "<LINK REL='shortcut icon' HREF='/favicons/custom.ico'>",
            "<link rel=\"icon\" type=\"image/png\" href=\"logo.png\">",
            "<link rel=\"icon\">",
            "</head>"
        );
        let found = CiphersHandle::icon_hrefs(html);
        assert_eq!(found.len(), 3, "icon links only: {found:?}");
        assert!(found[0].1, "apple-touch first in document order");
        assert_eq!(found[0].0, "https://cdn.example.com/apple.png");
        assert!(!found[1].1, "shortcut icon is not apple");
        assert_eq!(found[1].0, "/favicons/custom.ico");
        assert!(!found[2].1);
        assert_eq!(found[2].0, "logo.png");
    }

    /// Review fixes: userinfo stripped, www. preserved (probes must
    /// hit the host the entry points at), encoded-IP forms refused.
    #[test]
    fn extract_domain_strips_userinfo_keeps_www() {
        assert_eq!(
            CiphersHandle::extract_domain("https://admin@127.0.0.1/x"),
            "127.0.0.1"
        );
        assert_eq!(
            CiphersHandle::extract_domain("https://www.example.com/a?b"),
            "www.example.com"
        );
        assert_eq!(
            CiphersHandle::extract_domain("example.com:8443/x"),
            "example.com"
        );
    }

    #[test]
    fn host_fetchable_str_rejects_encoded_ips() {
        let refused = ["0177.0.0.1", "0x7f.0.0.1", "127.0.0.001"];
        for h in refused {
            assert!(!CiphersHandle::host_fetchable_str(h), "{h} must be refused");
        }
        // Zero-prefixed but non-numeric labels are legitimate domains.
        assert!(CiphersHandle::host_fetchable_str("0cloud.com"));
    }

    /// Links inside HTML comments are markup debris, never live tags.
    #[test]
    fn icon_hrefs_ignores_commented_links() {
        let html = concat!(
            "<!-- <link rel=\"icon\" href=\"https://evil.example/favicon.ico\"> -->",
            "<link rel=\"icon\" href=\"real.png\">"
        );
        let found = CiphersHandle::icon_hrefs(html);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "real.png");
    }

    /// Magic-byte validation gates every candidate response.
    #[test]
    fn looks_like_image_checks_magic_bytes() {
        assert!(CiphersHandle::looks_like_image(&[
            0x89, 0x50, 0x4E, 0x47, 0x0D
        ]));
        assert!(CiphersHandle::looks_like_image(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(CiphersHandle::looks_like_image(&[0x00, 0x00, 0x01, 0x00]));
        assert!(CiphersHandle::looks_like_image(b"RIFFxxxxWEBP"));
        assert!(!CiphersHandle::looks_like_image(b"<html>"));
        assert!(!CiphersHandle::looks_like_image(b"Not Found"));
        assert!(!CiphersHandle::looks_like_image(&[0x00, 0x01]));
    }
}

#[cfg(test)]
mod totp_meta_tests {
    use super::VaultState;

    /// Archived TOTP logins must vanish from the Authenticator card and its
    /// list search: archive hides from lists and search, not just the main
    /// list. Regression for the list_cipher_meta_full -> list_cipher_meta fix.
    #[tokio::test]
    async fn list_totp_meta_excludes_archived() {
        // VaultState creation probes the OS keyring; the env guard keeps
        // headless runs hermetic (same pattern as the sibling tests).
        if baluard_core::keyring_disabled() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"t3st-v4ult","profile":"mobile_low"}"#)
            .await
            .unwrap();
        // create_vault leaves the handle unlocked.

        // add_cipher returns the new cipher's bare UUID string.
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","totp_uri":"otpauth://totp/bank?secret=ABC"}}}"#,
            )
            .await
            .unwrap();

        assert_eq!(state.ciphers().list_totp_meta().await.unwrap().len(), 1);

        state.ciphers().archive_cipher(&id).await.unwrap();
        assert!(state.ciphers().list_totp_meta().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn update_cipher_refuses_malformed_kind_payload() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"kind-fallback-test-pass-1","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"bank-pass-1"}}}"#,
            )
            .await
            .unwrap();

        let payload = format!(r#"{{"id":"{id}","name":"Renamed","kind":{{"type":123}}}}"#);
        let err = state.ciphers().update_cipher(&payload).await;
        assert!(
            err.is_err(),
            "malformed kind must fail the update, not fall back silently"
        );
        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(stored.contains("\"login\""), "stored kind is untouched");
    }

    #[tokio::test]
    async fn update_cipher_refuses_kind_type_change() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"kind-swap-test-pass-1","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"bank-pass-1"}}}"#,
            )
            .await
            .unwrap();

        let payload = format!(r#"{{"id":"{id}","name":"Renamed","kind":{{"type":"secureNote"}}}}"#);
        let err = state.ciphers().update_cipher(&payload).await;
        assert!(
            err.is_err(),
            "kind-type change via generic update must be refused: {err:?}"
        );
        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(stored.contains("\"login\""), "stored kind is untouched");
    }

    async fn seeded_vault() -> (tempfile::TempDir, VaultState) {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"convert-test-pass-1","profile":"mobile_low"}"#)
            .await
            .unwrap();
        (dir, state)
    }

    #[tokio::test]
    async fn convert_login_to_secure_note_end_to_end() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","notes":"my old notes","kind":{"type":"login","data":{
                     "username":"user@example.com","password":"bank-pass-1",
                     "totp_uri":"otpauth://totp/bank","uris":[{"uri":"https://bank.example"}]}}}"#,
            )
            .await
            .unwrap();

        let report = state
            .ciphers()
            .convert_cipher(&format!(r#"{{"id":"{id}","target":"secureNote"}}"#))
            .await
            .expect("converts");
        // The report carries labels only, never values.
        assert!(report.contains("TOTP seed"));
        assert!(!report.contains("otpauth://"));
        assert!(!report.contains("bank-pass-1"));

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(stored.contains("\"secureNote\""), "kind swapped: {stored}");
        assert!(stored.contains("TOTP seed (old)"));
        assert!(stored.contains("Password (old)"));
        assert!(stored.contains("my old notes"), "existing notes kept");
        assert!(stored.contains("Converted from Login"));
        assert!(stored.contains("URI: https://bank.example"));
        assert!(state.ciphers().list_totp_meta().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn update_omitted_password_salvages_to_hidden_field() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"oldpw-1",
                     "totp_uri":"otpauth://totp/bank"}}}"#,
            )
            .await
            .unwrap();

        // Partial edit: no password key, no totp key.
        let payload =
            format!(r#"{{"id":"{id}","kind":{{"type":"login","data":{{"username":"new"}}}}}}"#);
        state.ciphers().update_cipher(&payload).await.unwrap();

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(
            stored.contains(r#""password":null"#),
            "login password cleared: {stored}"
        );
        assert!(
            stored.contains(r#""name":"Password","value":"oldpw-1","field_type":"Hidden""#),
            "password salvaged as Hidden field: {stored}"
        );
        // Seed inherits: the edit could not have seen it (reads strip it).
        assert!(
            stored.contains("otpauth://totp/bank"),
            "seed inherited: {stored}"
        );
    }

    #[tokio::test]
    async fn update_explicit_empty_password_clears_without_salvage() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"oldpw-2"}}}"#,
            )
            .await
            .unwrap();

        let payload = format!(
            r#"{{"id":"{id}","kind":{{"type":"login","data":{{"username":"u","password":""}}}}}}"#
        );
        state.ciphers().update_cipher(&payload).await.unwrap();

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(
            !stored.contains(r#""name":"Password""#),
            "no salvage on explicit clear"
        );
    }

    #[tokio::test]
    async fn update_salvage_numbers_colliding_field_names() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","custom_fields":[{"name":"Password","value":"mine","field_type":"Hidden"}],"kind":{"type":"login","data":{
                     "username":"u","password":"oldpw-3"}}}"#,
            )
            .await
            .unwrap();

        let payload =
            format!(r#"{{"id":"{id}","kind":{{"type":"login","data":{{"username":"n"}}}}}}"#);
        state.ciphers().update_cipher(&payload).await.unwrap();

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(
            stored.contains(r#""name":"Password_1","value":"oldpw-3""#),
            "collision numbered: {stored}"
        );
    }

    #[tokio::test]
    async fn convert_route_refuses_reprompt_entry() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Vault Root","reprompt":true,"kind":{"type":"login","data":{
                     "username":"u","password":"oldpw-5"}}}"#,
            )
            .await
            .unwrap();

        let err = state
            .ciphers()
            .convert_cipher(&format!(r#"{{"id":"{id}","target":"secureNote"}}"#))
            .await
            .expect_err("reprompt entries refuse server-side convert");
        assert!(err.contains("Reprompt-protected"), "refusal: {err}");
        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(stored.contains("\"login\""), "kind unchanged: {stored}");
    }

    #[tokio::test]
    async fn update_null_password_salvages_like_omission() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"oldpw-6"}}}"#,
            )
            .await
            .unwrap();

        let payload = format!(
            r#"{{"id":"{id}","kind":{{"type":"login","data":{{"username":"n","password":null}}}}}}"#
        );
        state.ciphers().update_cipher(&payload).await.unwrap();

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(
            stored.contains(r#""name":"Password","value":"oldpw-6","field_type":"Hidden""#),
            "null password salvages like an omission: {stored}"
        );
    }

    #[tokio::test]
    async fn update_null_seed_inherits_like_omission() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","totp_uri":"otpauth://totp/bank"}}}"#,
            )
            .await
            .unwrap();

        let payload = format!(
            r#"{{"id":"{id}","kind":{{"type":"login","data":{{"username":"n","totp_uri":null}}}}}}"#
        );
        state.ciphers().update_cipher(&payload).await.unwrap();

        let stored = state.ciphers().get_cipher(&id, false).await.unwrap();
        assert!(
            stored.contains("otpauth://totp/bank"),
            "null seed inherits: {stored}"
        );
    }

    #[tokio::test]
    async fn convert_route_rejects_unknown_target() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"bank-pass-1"}}}"#,
            )
            .await
            .unwrap();
        let err = state
            .ciphers()
            .convert_cipher(&format!(r#"{{"id":"{id}","target":"sshKey"}}"#))
            .await
            .unwrap_err();
        assert!(err.contains("cannot convert"), "{err}");
    }

    #[tokio::test]
    async fn convert_route_refuses_same_kind() {
        let (_dir, state) = seeded_vault().await;
        let id = state
            .ciphers()
            .add_cipher(
                r#"{"name":"Bank","kind":{"type":"login","data":{
                     "username":"u","password":"bank-pass-1"}}}"#,
            )
            .await
            .unwrap();
        let err = state
            .ciphers()
            .convert_cipher(&format!(r#"{{"id":"{id}","target":"login"}}"#))
            .await
            .unwrap_err();
        assert!(err.contains("already"), "{err}");
    }
}
