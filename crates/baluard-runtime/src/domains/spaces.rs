//! Spaces domain handle: collections, RBAC, members, groups, templates, outbox, contacts.

use baluard_core::vault::handle::CipherRead;
use base64::Engine;

use crate::state::VaultState;

#[derive(Clone, Copy)]
pub struct SpacesHandle<'a>(pub(crate) &'a VaultState);

impl<'a> SpacesHandle<'a> {
    /// People surface: every member row. Legacy vaults (no member
    /// directory) return an empty list — the UI shows owner-only state.
    pub async fn members_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let members =
            baluard_core::vault::members::list_members(&handle.path).map_err(|e| e.to_string())?;
        // §4.8-3: the viewer's own identity + role gate the UI actions —
        // computed once here, not per row.
        let self_member_id =
            baluard_core::vault::members::member_id_for_device(&handle.path, handle.device_id);
        let your_role = self_member_id
            .as_ref()
            .and_then(|mid| members.iter().find(|m| &m.id == mid))
            .and_then(|m| serde_json::to_value(m.role).ok())
            .and_then(|v| v.as_str().map(str::to_string));
        let rows: Vec<serde_json::Value> = members
            .iter()
            .map(|m| {
                serde_json::json!({
                    "id": m.id.to_string(),
                    "display_name": m.display_name,
                    "email": m.email,
                    "role": m.role,
                    "trust": m.trust,
                    "reset": m.reset.is_some(),
                    "removed": m.removed.is_some(),
                    "identity_rotated_at": m.identity_rotated_at,
                    "identity_signing_pubkey": m.identity_signing_pubkey,
                    "is_self": self_member_id == Some(m.id),
                })
            })
            .collect();
        Ok(serde_json::json!({ "members": rows, "your_role": your_role }).to_string())
    }

    /// Member-email wave: the admin corrects a member's self-declared
    /// email. The only writer of the delta-frozen field.
    pub async fn members_set_email(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id = match v["member_id"].as_str().map(uuid::Uuid::parse_str) {
            Some(Ok(id)) => id,
            _ => return Err("missing or malformed 'member_id'".into()),
        };
        let email = v["email"].as_str();
        handle
            .spaces_mut()
            .members_set_email(member_id, email)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    /// Mint a one-time invite code for the given role. The pending
    /// invite record ships to the repo via autosync (COVER_MUTATION).
    pub async fn members_invite(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        // Fail closed on role parsing: a typo'd or missing role must NEVER
        // silently become an Editor invite (write seat + keywrap).
        let role = match v["role"].as_str() {
            Some("admin") => baluard_core::vault::members::MemberRole::Admin,
            Some("editor") => baluard_core::vault::members::MemberRole::Editor,
            Some("viewer") => baluard_core::vault::members::MemberRole::Viewer,
            _ => {
                return Err(
                    "invalid or missing 'role'; expected 'admin', 'editor', or 'viewer'".into(),
                );
            }
        };
        let transport_username = v["transport_username"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // S3-4: an optional role template. Present-but-unparseable
        // refuses (fail closed) — silently dropping it would mint an
        // invite with no grants where the admin picked a template. A
        // non-STRING value (number, bool, object) is equally unparseable
        // and refuses too.
        let template_id = match v.get("template_id") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(raw)) if raw.trim().is_empty() => None,
            Some(serde_json::Value::String(raw)) => Some(
                uuid::Uuid::parse_str(raw.trim())
                    .map_err(|_| "invalid 'template_id'; expected a UUID".to_string())?,
            ),
            Some(_) => return Err("invalid 'template_id'; expected a UUID".to_string()),
        };
        // Family-spaces §8: on a family vault an invite without an
        // explicit template carries the family default — Read on the
        // Shared collection — so every join lands with household basics
        // without the admin hand-building a template first.
        let family_shared = {
            let s = handle.get_settings().map_err(|e| e.to_string())?;
            if baluard_core::vault::space::read_purpose(&handle.path)
                == baluard_core::vault::space::SpacePurpose::Family
            {
                s.family_shared_collection
            } else {
                None
            }
        };
        let code = match template_id {
            Some(template_id) => handle
                .peers_mut()
                .invite_create_with_template(role, transport_username.clone(), template_id)
                .map_err(|e| e.to_string())?,
            None => match family_shared {
                Some(shared_id) => handle
                    .peers_mut()
                    .invite_create_with_embedded_grants(
                        role,
                        transport_username.clone(),
                        baluard_core::vault::templates::EmbeddedTemplate {
                            name: "Family member (Shared read)".into(),
                            grants: vec![baluard_core::vault::templates::TemplateGrant {
                                collection_id: shared_id,
                                access: baluard_core::vault::collections::CollectionAccess::Read,
                                expires_in_days: None,
                            }],
                        },
                        // The family default is never a minor invite:
                        // flagged children come from the creation
                        // wizard with per-person grants.
                        false,
                    )
                    .map_err(|e| e.to_string())?,
                None => handle
                    .spaces_mut()
                    .invite_create(role, transport_username.clone())
                    .map_err(|e| e.to_string())?,
            },
        };
        let vault_id = handle.vault_id;
        // P8c: the seat grant is network I/O — release the exclusive vault
        // lock before touching the forge API so cipher reads/unlock never
        // wait on an HTTP round-trip.
        drop(guard);

        // Grant the read-only transport seat so the joiner can clone.
        // Best-effort: a seat failure never fails the invite — the
        // response reports it and the owner can grant access manually.
        let mut seat_granted = false;
        let mut seat_error: Option<String> = None;
        if let Some(username) = transport_username {
            match vault_transport_coords_by_id(vault_id) {
                Some((provider, owner, repo)) => {
                    match crate::providers::add_collaborator(
                        provider,
                        &owner,
                        &repo,
                        &username,
                        baluard_core::providers::types::CollaboratorPermission::ReadOnly,
                    )
                    .await
                    {
                        Ok(_) => seat_granted = true,
                        Err(e) => seat_error = Some(e.to_string()),
                    }
                }
                None => {
                    seat_error =
                        Some("vault has no provider remote; grant clone access manually".into())
                }
            }
        }
        Ok(
            serde_json::json!({ "code": code, "seat_granted": seat_granted, "seat_error": seat_error })
                .to_string(),
        )
    }

    /// §4.8-3: member reset (admin-only, core-gated). Returns the
    /// successor member id and the one-time reset code the admin hands
    /// back to the member out-of-band.
    pub async fn members_reset(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id = uuid::Uuid::parse_str(v["member_id"].as_str().ok_or("missing member_id")?)
            .map_err(|e| e.to_string())?;
        let outcome = handle
            .spaces_mut()
            .member_reset(member_id, None)
            .map_err(|e| e.to_string());
        drop(guard);
        if let Err(e) = &outcome {
            // A quorum refusal leaves a pending ask on disk — ship it.
            self.ship_pending_approval().await;
            return Err(e.clone());
        }
        let (successor_id, reset_code) = outcome.unwrap();
        Ok(serde_json::json!({
            "successor_id": successor_id.to_string(),
            "reset_code": reset_code,
        })
        .to_string())
    }

    /// §4.8-3: ownership transfer (owner-only, core-gated).
    pub async fn members_transfer(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id = uuid::Uuid::parse_str(v["member_id"].as_str().ok_or("missing member_id")?)
            .map_err(|e| e.to_string())?;
        let outcome = handle
            .spaces_mut()
            .transfer_ownership(member_id)
            .map_err(|e| e.to_string());
        drop(guard);
        if let Err(e) = &outcome {
            self.ship_pending_approval().await;
            return Err(e.clone());
        }
        Ok("{}".into())
    }

    /// §13: an admin claims ownership when the Owner cannot act. The
    /// quorum ask binds both member ids; a refusal ships the ask to
    /// peers so a second admin can confirm the SAME ask by repeating
    /// the claimant's id.
    pub async fn members_claim(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id = uuid::Uuid::parse_str(v["member_id"].as_str().ok_or("missing member_id")?)
            .map_err(|e| e.to_string())?;
        // D61 contest window: snapshot the pending record before the
        // claim so an ARMED window can be told apart from a plain
        // refusal after the call. The arming must surface as success,
        // or the daemon skips the cover commit and the record - the
        // owner's only notice - never syncs.
        let before = handle.spaces().ownership_contest_status().ok().flatten();
        let outcome = handle
            .spaces_mut()
            .ownership_claim(member_id)
            .map_err(|e| e.to_string());
        let after = handle.spaces().ownership_contest_status().ok().flatten();
        drop(guard);
        match outcome {
            Ok(()) => Ok(serde_json::json!({ "executed": true }).to_string()),
            Err(e) => {
                // Armed iff a record exists after the call, names this
                // ask, and DIFFERS from the before-snapshot (a fresh
                // or superseded window). An unchanged record is the
                // re-touch refusal - still an Err.
                let armed = match &after {
                    Some((old, new, until)) => {
                        *new == member_id
                            && old != new
                            && before
                                .as_ref()
                                .map(|b| b.2 != *until || b.0 != *old || b.1 != *new)
                                .unwrap_or(true)
                    }
                    None => false,
                };
                if armed {
                    // A fresh (or superseded) contest record is on
                    // disk: return success so COVER commits and the
                    // autosync nudge ship the owner's notice.
                    return Ok(serde_json::json!({
                        "armed": true,
                        "window_until": after.as_ref().unwrap().2,
                    })
                    .to_string());
                }
                self.ship_pending_approval().await;
                Err(e)
            }
        }
    }

    /// Screen 6: aggregated actionable notices for the People surface.
    /// Filesystem-derived notices (reset-pending members, stale invites,
    /// malformed join requests) are always current; transport seat checks
    /// run only when `refresh_transport` is true — network I/O, executed
    /// WITHOUT the vault lock (P8c-1 lesson), bounded by client timeouts.
    pub async fn notices_list(&self, payload: &str) -> Result<String, String> {
        let v = serde_json::from_str(payload).unwrap_or(serde_json::Value::Null);
        let refresh_transport = v["refresh_transport"].as_bool().unwrap_or(false);

        let (members, invites, malformed, pending_requests, vault_id, collections) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let members = baluard_core::vault::members::list_members(&handle.path)
                .map_err(|e| e.to_string())?;
            let invites = baluard_core::vault::members::list_pending_invites(&handle.path)
                .map_err(|e| e.to_string())?;
            let (requests, malformed) = handle
                .spaces()
                .join_queue_list()
                .map_err(|e| e.to_string())?;
            let pending_requests = requests.len();
            // S3-3 surfacing: pending grant expirations are member-visible
            // (plan line 153) so holidays do not extend contractor access.
            // Read-only here — the rotation itself runs in the admin's
            // unlock sweep; expired-but-unenforced grants are surfaced as
            // their own notice until it lands.
            let collections = handle.spaces().collections_list().unwrap_or_default();
            (
                members,
                invites,
                malformed,
                pending_requests,
                handle.vault_id,
                collections,
            )
        };

        let mut notices = Vec::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let stale_cutoff = now.saturating_sub(7 * 24 * 3600);

        // Reset-pending members: the notice lives only while the reset
        // chain is ALIVE — the successor exists, is not removed, and has
        // not re-joined (no device binding). A successor removed before
        // re-joining means the admin evicted the re-join path; emitting
        // then would ghost forever (both rows tombstoned, nothing can
        // clear it).
        for m in &members {
            if let Some(reset) = &m.reset {
                let successor = members.iter().find(|s| s.id == reset.successor);
                let chain_alive = successor.map(|s| s.removed.is_none()).unwrap_or(false);
                let devices_dir = self
                    .0
                    .vault_path
                    .join("meta/members")
                    .join(reset.successor.to_string())
                    .join("devices");
                let rejoined = std::fs::read_dir(&devices_dir)
                    .map(|d| d.count() > 0)
                    .unwrap_or(false);
                if chain_alive && !rejoined {
                    notices.push(serde_json::json!({
                        "kind": "reset_pending",
                        "name": m.display_name,
                    }));
                }
            }
        }
        // Stale invites: GitHub invitations expire after 7 days; an
        // expired one is simply absent server-side, so "likely expired"
        // is the honest framing. Old records without created_at (0) are
        // never treated as stale.
        let stale_count = invites
            .iter()
            .filter(|i| i.created_at != 0 && i.created_at < stale_cutoff)
            .count();
        if stale_count > 0 {
            notices.push(serde_json::json!({
                "kind": "stale_invite",
                "count": stale_count,
            }));
        }
        // Unreadable join requests: inert but worth surfacing.
        if malformed > 0 {
            notices.push(serde_json::json!({
                "kind": "malformed_requests",
                "count": malformed,
            }));
        }

        // Grant expirations (S3-3): expiring within 7 days = act now;
        // expired-but-still-present = the admin client's sweep has not
        // landed yet (it executes at the next admin unlock and
        // converges on pull). Counts only — grant rows live on
        // collections.list.
        let expiring = collections
            .iter()
            .flat_map(|(_, _, grants)| grants.iter())
            .filter(|g| {
                g.expires_at
                    .is_some_and(|e| e > now && e - now <= 7 * 24 * 3600)
            })
            .count();
        if expiring > 0 {
            notices.push(serde_json::json!({
                "kind": "grant_expiring",
                "count": expiring,
            }));
        }
        let expired = collections
            .iter()
            .flat_map(|(_, _, grants)| grants.iter())
            .filter(|g| g.expires_at.is_some_and(|e| e != 0 && e <= now))
            .count();
        if expired > 0 {
            notices.push(serde_json::json!({
                "kind": "grant_expired",
                "count": expired,
            }));
        }

        // Transport seat statuses (optional network; best-effort). §4.5
        // ensure_access_accepted: an expired invitation (GitHub's 7-day
        // window) reads as `None` and is healed by a re-invite with the
        // member's approved permission — surfaced per member so the admin
        // sees who is waiting vs who has access. Tombstoned rows (reset /
        // removed) never get seat checks: their seats were struck at
        // offboarding, and a None must never resurrect their access.
        let mut transport = Vec::new();
        if refresh_transport
            && let Some((provider, owner, repo)) = vault_transport_coords_by_id(vault_id)
        {
            let mut seen = std::collections::BTreeSet::new();
            for m in members.iter() {
                if m.reset.is_some() || m.removed.is_some() {
                    continue;
                }
                // Unbound rows (pending joiners, reset successors
                // awaiting re-join) are not live members yet: their
                // seat state is meaningless and a `None` must never
                // re-invite them ahead of approval — the staging rule
                // keeps them read-only at best. The reset-pending and
                // stale-invite notices already cover their wait states.
                let devices_dir = self
                    .0
                    .vault_path
                    .join("meta/members")
                    .join(m.id.to_string())
                    .join("devices");
                let bound = std::fs::read_dir(&devices_dir)
                    .map(|d| d.count() > 0)
                    .unwrap_or(false);
                if !bound {
                    continue;
                }
                // The owner's repo access is structural (they own the
                // repo); a managed-seat check there only produces forge
                // errors after an ownership transfer (GitHub 422s the
                // re-add of a repo owner).
                if m.role == baluard_core::vault::members::MemberRole::Owner {
                    continue;
                }
                let Some(username) = m
                    .transport_username
                    .as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                else {
                    continue;
                };
                if !seen.insert(username.to_string()) {
                    continue;
                }
                // Staging rule: viewers stay read-only; editor and
                // above ride write.
                let permission = match m.role {
                    baluard_core::vault::members::MemberRole::Viewer => {
                        baluard_core::providers::types::CollaboratorPermission::ReadOnly
                    }
                    _ => baluard_core::providers::types::CollaboratorPermission::Write,
                };
                let row = match crate::providers::ensure_access_accepted(
                    provider, &owner, &repo, username, permission,
                )
                .await
                {
                    Ok((status, reinvited)) => serde_json::json!({
                        "username": username,
                        "status": status.to_string(),
                        "reinvited": reinvited,
                    }),
                    Err(e) => serde_json::json!({
                        "username": username,
                        "status": format!("unknown: {e}"),
                    }),
                };
                transport.push(row);
            }
        }

        Ok(serde_json::json!({
            "notices": notices,
            "pending_requests": pending_requests,
            "transport": transport,
        })
        .to_string())
    }

    /// Stage an out-of-band introduction code into the join queue. The
    /// admin received the code from the joiner (chat, email); this is the
    /// consuming step the whole join loop was missing a surface for.
    pub async fn requests_stage(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let intro_code = v["intro_code"]
            .as_str()
            .ok_or("missing intro_code")?
            .trim()
            .to_string();
        // Re-staging the same reply must not pile up dead duplicates: the
        // invite is consumed at approval, so a second request row for the
        // same (invite, device) could never be approved. Idempotent: an
        // already-staged reply returns its existing request id.
        let intro = baluard_core::vault::members::Introduction::decode(&intro_code)
            .map_err(|e| e.to_string())?;
        let (existing, _) = handle
            .spaces()
            .join_queue_list()
            .map_err(|e| e.to_string())?;
        if let Some(row) = existing
            .iter()
            .find(|r| r.invite_id == intro.invite_id && r.device_id == intro.device_id)
        {
            // Retroactive: a row staged before the address-book seed
            // existed still gets the joiner's card on re-stage.
            Self::seed_contact_card(handle, &intro_code)?;
            return Ok(serde_json::json!({ "req_id": row.req_id.to_string() }).to_string());
        }
        // Import BEFORE submit: a failure leaves nothing persisted, so a
        // retry is a clean redo. A card-less introduction (old clients)
        // stages fine.
        Self::seed_contact_card(handle, &intro_code)?;
        let req_id = handle
            .spaces_mut()
            .join_queue_submit(&intro_code)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "req_id": req_id.to_string() }).to_string())
    }

    /// Best-effort address-book seed from a staged introduction. Fails only
    /// on real errors (I/O, malformed decode); a card-less introduction
    /// (old clients) is tolerated. Idempotent: upsert never downgrades.
    fn seed_contact_card(
        handle: &mut baluard_core::vault::VaultHandle,
        intro_code: &str,
    ) -> Result<(), String> {
        match handle.peers_mut().contacts_import_intro(intro_code) {
            Ok(_) => Ok(()),
            Err(e) => {
                let msg = e.to_string();
                if msg.contains("carries no contact card") {
                    Ok(())
                } else {
                    Err(msg)
                }
            }
        }
    }

    /// Join queue: well-shaped staged requests plus the malformed count.
    pub async fn requests_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let (requests, malformed) = handle
            .spaces()
            .join_queue_list()
            .map_err(|e| e.to_string())?;
        let rows: Vec<serde_json::Value> = requests
            .iter()
            .map(|r| {
                serde_json::json!({
                    "req_id": r.req_id.to_string(),
                    "invite_id": r.invite_id.to_string(),
                    "device_id": r.device_id.to_string(),
                    "display_name": r.display_name,
                    "email": r.email,
                    "secret_ok": r.secret_ok,
                })
            })
            .collect();
        Ok(serde_json::json!({ "requests": rows, "malformed": malformed }).to_string())
    }

    /// Approve a queued request through the standard verification path.
    /// Consumed only on success — refusals stay queued for retry.
    pub async fn requests_approve(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let req_id = uuid::Uuid::parse_str(v["req_id"].as_str().ok_or("missing req_id")?)
            .map_err(|e| e.to_string())?;
        // P8c: read the invite's transport username + role BEFORE the
        // approval consumes it, so the seat can be re-permitted afterwards
        // to match the approved role (viewers stay read-only).
        let (transport_username, invite_role) = {
            let intro = baluard_core::vault::members::read_request(&handle.path, req_id)
                .map_err(|e| e.to_string())?;
            match baluard_core::vault::members::read_pending_invite(&handle.path, intro.invite_id) {
                Ok(pending) => (pending.transport_username, Some(pending.role)),
                Err(_) => (None, None),
            }
        };
        let member_id = handle
            .spaces_mut()
            .approve_queued_join(req_id)
            .map_err(|e| e.to_string())?;
        let vault_id = handle.vault_id;
        // P8c: the seat permission follows the APPROVED role (the staging
        // rule: viewers stay read-only; editor and above ride push). Drop
        // the vault lock before the forge API call (network I/O must not
        // block cipher reads or unlock).
        let permission = invite_role.map(|role| match role {
            baluard_core::vault::members::MemberRole::Viewer => {
                baluard_core::providers::types::CollaboratorPermission::ReadOnly
            }
            _ => baluard_core::providers::types::CollaboratorPermission::Write,
        });
        drop(guard);

        let mut seat_upgraded = false;
        if let (Some(username), Some(permission)) = (
            transport_username.filter(|u| !u.trim().is_empty()),
            permission,
        ) && let Some((provider, owner, repo)) = vault_transport_coords_by_id(vault_id)
        {
            seat_upgraded =
                crate::providers::add_collaborator(provider, &owner, &repo, &username, permission)
                    .await
                    .is_ok();
        }
        Ok(serde_json::json!({
            "member_id": member_id.to_string(),
            "seat_upgraded": seat_upgraded,
        })
        .to_string())
    }

    /// Deny (drop) a queued request.
    pub async fn requests_deny(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let req_id = uuid::Uuid::parse_str(v["req_id"].as_str().ok_or("missing req_id")?)
            .map_err(|e| e.to_string())?;
        handle
            .spaces_mut()
            .deny_queued_join(req_id)
            .map_err(|e| e.to_string())?;
        Ok("{}".into())
    }

    /// P8c-2: offboard members with the transport pre-flight. Each
    /// removed member's provider seat is struck BEFORE the rotation; a
    /// failed strike refuses the removal unless `offline_override` is
    /// explicit (provider outage / offline admin). The strike is network
    /// I/O and runs WITHOUT the vault write lock; only the rotation
    /// itself takes the lock.
    pub async fn members_remove(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let mut ids = Vec::new();
        for x in v["member_ids"].as_array().ok_or("missing member_ids")? {
            let s = x.as_str().ok_or("member id must be a string")?;
            ids.push(uuid::Uuid::parse_str(s).map_err(|e| e.to_string())?);
        }
        let offline_override = v["offline_override"].as_bool().unwrap_or(false);
        self.remove_members_exec(ids, offline_override, "removed")
            .await
    }

    /// Family-spaces §6: file the calling device's departure request.
    /// Any live member may file; the Owner row refuses until ownership
    /// transfers. Idempotent on re-file.
    pub async fn members_leave_file(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let member_id =
            baluard_core::vault::members::file_leave_record(&handle.path, handle.device_id)
                .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "member_id": member_id.to_string() }).to_string())
    }

    /// Pending departures for the admin surfaces (manage-gated).
    /// D61 contest window (family-spaces v1.1): the current owner
    /// cancels a pending ownership claim.
    pub async fn member_contest_cancel(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .spaces_mut()
            .ownership_contest_cancel()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "cancelled": true }).to_string())
    }

    /// Pending ownership-claim contest (owner-device notice surface).
    pub async fn member_contest_status(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .spaces()
            .assert_can_manage_members()
            .map_err(|e| e.to_string())?;
        let pending = handle
            .spaces()
            .ownership_contest_status()
            .map_err(|e| e.to_string())?;
        Ok(match pending {
            Some((old, new, until)) => serde_json::json!({
                "pending": true,
                "old_owner_id": old.to_string(),
                "new_owner_id": new.to_string(),
                "window_until": until,
            })
            .to_string(),
            None => serde_json::json!({"pending": false}).to_string(),
        })
    }

    pub async fn members_leave_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .spaces()
            .assert_can_manage_members()
            .map_err(|e| e.to_string())?;
        let pending = baluard_core::vault::members::list_leave_records(&handle.path)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "pending": pending }).to_string())
    }

    /// Execute an approved departure: the standard removal ceremony
    /// (strike, tombstone "left", rotation) plus the family extras —
    /// collection-key rotation for every collection the leaver could
    /// open, a kit re-issue whose new phrase returns exactly once, and
    /// a refusal while the leaver still owns the transport repo.
    pub async fn members_leave_approve(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let member_id = uuid::Uuid::parse_str(v["member_id"].as_str().ok_or("missing member_id")?)
            .map_err(|e| e.to_string())?;
        let offline_override = v["offline_override"].as_bool().unwrap_or(false);

        // Pre-flight under a READ lock: the record must still be live,
        // the actor must manage, and the repo must not be the leaver's.
        // The leaver's openable set and the kit fact are snapshotted
        // inside remove_members_exec, before the removal prunes the rows.
        {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            handle
                .spaces()
                .assert_can_manage_members()
                .map_err(|e| e.to_string())?;
            if !baluard_core::vault::members::leave_record_exists(&handle.path, member_id) {
                return Err("No pending departure for that member.".into());
            }
            // Repo ownership: the seat coordinate owner IS the leaver's
            // transport username -> migration must come first or the
            // vault's transport dies with their account.
            let vault_id = handle.vault_id;
            if let Some((_, username)) =
                baluard_core::vault::members::member_file_by_id(&handle.path, member_id)
                    .map(|m| ((), m.transport_username.clone()))
                && let (Some(username), Some((_, owner, _))) = (
                    username.filter(|u| !u.trim().is_empty()),
                    vault_transport_coords_by_id(vault_id),
                )
                && username.eq_ignore_ascii_case(&owner)
            {
                return Err(
                            "This member owns the vault's repository. Move it to your own account first (vault migration), then approve the departure."
                                .into(),
                        );
            }
        }

        // The removal ceremony (strike + tombstone "left" + rotation).
        let mut report = self
            .remove_members_exec(vec![member_id], offline_override, "left")
            .await?;
        let mut parsed: serde_json::Value =
            serde_json::from_str(&report).map_err(|e| e.to_string())?;

        {
            let guard = self.0.inner.read().await;
            if let Some(handle) = guard.as_ref() {
                baluard_core::vault::members::consume_leave_record(&handle.path, member_id);
            }
        }
        if let Some(obj) = parsed.as_object_mut() {
            obj.insert("reason".into(), serde_json::Value::String("left".into()));
        }
        report = parsed.to_string();
        Ok(report)
    }

    /// Collections `member_id` could open pre-removal. An Admin (or the
    /// Owner) holds the SGK, and resolve_ck unwraps ANY collection key
    /// from it, so their openable set is ALL collections regardless of
    /// grants (ADR 0086 section 6). Everyone else: any grant
    /// row that names them directly or through a group, EXPIRED ONES
    /// INCLUDED: an expired grant still decrypts until a sweep rotates,
    /// and the departure must prune the dead row either way.
    fn leaver_openable_collections(
        handle: &baluard_core::vault::VaultHandle,
        member_id: uuid::Uuid,
    ) -> Result<Vec<uuid::Uuid>, String> {
        let role = baluard_core::vault::members::member_file_by_id(&handle.path, member_id)
            .map(|row| row.role);
        let is_admin = matches!(
            role,
            Some(baluard_core::vault::members::MemberRole::Owner)
                | Some(baluard_core::vault::members::MemberRole::Admin)
        );
        if is_admin {
            return Ok(handle
                .spaces()
                .collections_list()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(id, _, _)| id)
                .collect());
        }
        let groups: std::collections::HashSet<uuid::Uuid> = handle
            .spaces()
            .groups_list()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|(_, _, members)| members.contains(&member_id))
            .map(|(id, _, _)| id)
            .collect();
        let mut out = Vec::new();
        for (cid, _, grants) in handle
            .spaces()
            .collections_list()
            .map_err(|e| e.to_string())?
        {
            let openable = grants.iter().any(|g| match &g.target {
                baluard_core::vault::collections::GrantTarget::Member { id } => *id == member_id,
                baluard_core::vault::collections::GrantTarget::Group { id } => groups.contains(id),
            });
            if openable {
                out.push(cid);
            }
        }
        Ok(out)
    }

    /// Replacement grants for a reset successor: the same openable set
    /// the departure ceremony captures, but with the member's real
    /// access levels so the replacement invite restores what the child
    /// had (family-spaces section 8). Admins ride the SGK, so their
    /// cosmetic re-grants come back as Read.
    #[allow(clippy::type_complexity)]
    pub(crate) fn replacement_grants_for_member(
        handle: &baluard_core::vault::VaultHandle,
        member_id: uuid::Uuid,
    ) -> Result<
        Vec<(
            uuid::Uuid,
            baluard_core::vault::collections::CollectionAccess,
        )>,
        String,
    > {
        use baluard_core::vault::collections::{CollectionAccess, GrantTarget};
        use baluard_core::vault::members::MemberRole;
        let role = baluard_core::vault::members::member_file_by_id(&handle.path, member_id)
            .map(|row| row.role);
        if matches!(role, Some(MemberRole::Owner) | Some(MemberRole::Admin)) {
            return Ok(handle
                .spaces()
                .collections_list()
                .map_err(|e| e.to_string())?
                .into_iter()
                .map(|(id, _, _)| (id, CollectionAccess::Read))
                .collect());
        }
        let groups: std::collections::HashSet<uuid::Uuid> = handle
            .spaces()
            .groups_list()
            .map_err(|e| e.to_string())?
            .into_iter()
            .filter(|(_, _, members)| members.contains(&member_id))
            .map(|(id, _, _)| id)
            .collect();
        let rank = |a: &CollectionAccess| match a {
            CollectionAccess::Read => 0,
            CollectionAccess::Write => 1,
            CollectionAccess::Manage => 2,
        };
        let mut best: std::collections::HashMap<uuid::Uuid, CollectionAccess> =
            std::collections::HashMap::new();
        for (cid, _, grants) in handle
            .spaces()
            .collections_list()
            .map_err(|e| e.to_string())?
        {
            for g in &grants {
                let hit = match &g.target {
                    GrantTarget::Member { id } => *id == member_id,
                    GrantTarget::Group { id } => groups.contains(id),
                };
                if hit
                    && best
                        .get(&cid)
                        .map(|b| rank(b) < rank(&g.access))
                        .unwrap_or(true)
                {
                    best.insert(cid, g.access);
                }
            }
        }
        Ok(best.into_iter().collect())
    }

    /// Shared removal executor: pre-flight under a read lock, provider
    /// strikes (bounded, overridable), then the rotation under the
    /// write lock with the caller's tombstone reason.
    async fn remove_members_exec(
        &self,
        ids: Vec<uuid::Uuid>,
        offline_override: bool,
        reason: &str,
    ) -> Result<String, String> {
        // Pre-flight capture under a READ lock: authorization, batch
        // validation, and the seats to strike — via the SAME precheck
        // member_remove runs, so strikes can never happen for an
        // unauthorized caller or an invalid batch (a Viewer must not be
        // able to strip a member's repo access).
        let (vault_id, usernames, leaver_sets, had_kit) = {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let outcome = handle
                .spaces()
                .member_remove_precheck(&ids)
                .map_err(|e| e.to_string());
            let vault_id = handle.vault_id;
            // BL0128: snapshot the openable sets and the kit fact BEFORE
            // the removal tombstones the rows — the rotation below needs
            // the pre-removal view.
            let snapshot: Result<
                (Vec<(uuid::Uuid, Vec<uuid::Uuid>)>, bool),
                String,
            > = (|| {
                let mut leaver_sets: Vec<(uuid::Uuid, Vec<uuid::Uuid>)> = Vec::new();
                let mut had_kit = false;
                for id in &ids {
                    leaver_sets
                        .push((*id, Self::leaver_openable_collections(handle, *id)?));
                    if baluard_core::vault::members::member_file_by_id(&handle.path, *id)
                        .map(|m| {
                            matches!(
                                m.role,
                                baluard_core::vault::members::MemberRole::Owner
                                    | baluard_core::vault::members::MemberRole::Admin
                            )
                        })
                        .unwrap_or(false)
                        && baluard_core::vault::recovery_kit::kit_exists(&handle.path)
                            .map_err(|e| e.to_string())?
                    {
                        had_kit = true;
                    }
                }
                Ok((leaver_sets, had_kit))
            })();
            drop(guard);
            if let Err(e) = &outcome {
                // Quorum refusal: the pending ask must reach the other
                // admins before anything else can happen.
                self.ship_pending_approval().await;
                return Err(e.clone());
            }
            let (leaver_sets, had_kit) = match snapshot {
                Ok(v) => v,
                Err(e) => {
                    // Snapshot failure: still ship the pending ask before
                    // bailing, so the other admins never miss it.
                    self.ship_pending_approval().await;
                    return Err(e);
                }
            };
            (vault_id, outcome.unwrap(), leaver_sets, had_kit)
        };

        // Strike seats before the rotation. A failure refuses the whole
        // removal unless the admin explicitly overrides: a removed member
        // keeping push access is worse than delaying the offboarding.
        let mut seats_struck = Vec::new();
        let mut seat_failures = Vec::new();
        if !usernames.is_empty() {
            if let Some((provider, owner, repo)) = vault_transport_coords_by_id(vault_id) {
                for username in &usernames {
                    // P8c-2 review: the strike is bounded even if the
                    // provider client hangs — an unbounded call would
                    // wedge the route forever.
                    let strike =
                        crate::providers::remove_collaborator(provider, &owner, &repo, username);
                    match tokio::time::timeout(std::time::Duration::from_secs(20), strike).await {
                        Ok(Ok(())) => seats_struck.push(username.clone()),
                        Ok(Err(e)) => seat_failures.push(format!("{username}: {e}")),
                        Err(_) => {
                            seat_failures.push(format!("{username}: provider strike timed out"))
                        }
                    }
                }
            }
            if !seat_failures.is_empty() && !offline_override {
                return Err(format!(
                    "provider seat removal failed ({}); the offboarding was NOT run. Retry, or repeat with offline_override to remove anyway.",
                    seat_failures.join("; ")
                ));
            }
        }

        // The rotation: local crypto + git only, under the write lock.
        let (report, rotated, rotation_failed, kit_phrase, kit_reissue_failed) = {
            let mut guard = self.0.inner.write().await;
            let handle = guard.as_mut().ok_or("Vault is locked")?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            // M5: persist the leaver rotation sets BEFORE member_remove_with_reason
            // tombstones the rows, so a crash mid-rotation can resume on retry.
            for (idx, (member, collections)) in leaver_sets.iter().enumerate() {
                let member_kit = idx == 0 && had_kit;
                if !collections.is_empty() || member_kit {
                    baluard_core::vault::space_meta::write_demote_rotate_pending(
                        &handle.path,
                        *member,
                        collections,
                        member_kit,
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            let report = handle
                .spaces_mut()
                .member_remove_with_reason(&ids, reason)
                .map_err(|e| e.to_string())?;
            // BL0128: the removed guardians memorized every CK they
            // could open, and the kit phrase unwraps the fresh Root Key
            // until re-issued. Failures surface in the response and
            // cannot abort — the removal has already executed.
            let mut rotation_failed: Vec<String> = Vec::new();
            let mut rotated = 0usize;
            let mut remaining_by_member: Vec<(uuid::Uuid, Vec<uuid::Uuid>)> = Vec::new();
            for (member, collections) in &leaver_sets {
                let mut remaining = Vec::new();
                for cid in collections {
                    match handle.spaces_mut().collection_rotate_key(*cid, Some(*member)) {
                        Ok(true) => rotated += 1,
                        Ok(false) => {}
                        Err(e) => {
                            remaining.push(*cid);
                            rotation_failed.push(format!("{cid}: {e}"));
                        }
                    }
                }
                remaining_by_member.push((*member, remaining));
            }
            let mut kit_phrase = None;
            let mut kit_reissue_failed: Option<String> = None;
            if had_kit {
                match handle.spaces().space_recovery_kit_enable() {
                    Ok(phrase) => kit_phrase = Some(phrase),
                    Err(e) => kit_reissue_failed = Some(e.to_string()),
                }
            }
            for (idx, (member, remaining)) in remaining_by_member.iter().enumerate() {
                let member_kit_pending = idx == 0 && kit_reissue_failed.is_some();
                if remaining.is_empty() && !member_kit_pending {
                    baluard_core::vault::space_meta::clear_demote_rotate_pending(
                        &handle.path,
                        *member,
                    );
                } else {
                    let _ = baluard_core::vault::space_meta::write_demote_rotate_pending(
                        &handle.path,
                        *member,
                        remaining,
                        member_kit_pending,
                    );
                }
            }
            (report, rotated, rotation_failed, kit_phrase, kit_reissue_failed)
        };
        // P8c-2 review: a member added between the pre-flight and the
        // rotation would be offboarded with a seat no one struck —
        // surface the gap for the notices surface instead of hiding it.
        let mut unstruck_seats: Vec<String> = report
            .transport_usernames
            .iter()
            .filter(|u| {
                !seats_struck.contains(u)
                    && !seat_failures
                        .iter()
                        .any(|f| f.starts_with(format!("{u}: ").as_str()))
            })
            .cloned()
            .collect();
        unstruck_seats.extend(seat_failures.clone());
        Ok(serde_json::json!({
            "removed": report.removed_members,
            "new_epoch": report.new_epoch,
            "seats_struck": seats_struck,
            "unstruck_seats": unstruck_seats,
            "collections_rotated": rotated,
            "rotation_failed": rotation_failed,
            "new_kit_phrase": kit_phrase,
            "kit_reissue_failed": kit_reissue_failed,
        })
        .to_string())
    }

    /// Activity surface: the sharing event log (human sentences),
    /// newest last.
    pub async fn activity_events(&self, payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
        let limit = v["limit"].as_u64().unwrap_or(100).min(500) as usize;
        let events = handle
            .spaces()
            .share_events(limit)
            .map_err(|e| e.to_string())?;
        let rows: Vec<serde_json::Value> = events
            .iter()
            .map(|e| {
                serde_json::json!({
                    "seq": e.seq,
                    "at": e.at,
                    "kind": e.kind,
                    "detail": e.detail,
                })
            })
            .collect();
        serde_json::to_string(&rows).map_err(|e| e.to_string())
    }

    /// Activity surface: this device's local refusal log lines.
    pub async fn activity_refusals(&self, payload: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault is locked")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
        let limit = v["limit"].as_u64().unwrap_or(50).min(200) as usize;
        let lines = handle.spaces().refusal_log(limit);
        serde_json::to_string(&lines).map_err(|e| e.to_string())
    }

    /// Family-spaces §3: the collections where `member_id` may write —
    /// own unexpired Write+ grants plus Write+ grants through the
    /// member's groups. Sorted and deduped so the caller's
    /// zero/one/many decision is deterministic.
    pub(crate) fn family_writable_collections(
        handle: &baluard_core::vault::VaultHandle,
        _member_id: uuid::Uuid,
    ) -> Result<Vec<uuid::Uuid>, String> {
        // Member devices resolve their writables through the member-side
        // listing: it folds direct AND group grants via plaintext
        // memberships and needs no SGK (groups_list refuses on member
        // devices, so a grant-table scan can never work here). Members
        // are the only callers of this helper — admins take the
        // type-based routing branch above.
        // Rank floor: grants scope WHERE an editor writes but never lift
        // a viewer's rank, so a viewer's writable set is empty no matter
        // what its grants say (the floor is enforced again at write time).
        if matches!(
            baluard_core::vault::members::member_role_for_device(&handle.path, handle.device_id),
            Some(baluard_core::vault::members::MemberRole::Viewer)
        ) {
            return Ok(Vec::new());
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut out = std::collections::BTreeSet::new();
        for row in handle
            .spaces()
            .my_collections_list()
            .map_err(|e| e.to_string())?
        {
            let unexpired = row.expires_at.map(|e| e > now).unwrap_or(true);
            if unexpired
                && matches!(
                    row.access,
                    baluard_core::vault::collections::CollectionAccess::Write
                        | baluard_core::vault::collections::CollectionAccess::Manage
                )
            {
                out.insert(row.collection_id);
            }
        }
        Ok(out.into_iter().collect())
    }

    // ── founding.rs copy accessors (family-spaces step 8b) ──
    // The copy flow reads decrypted ciphers out of one open vault and
    // re-adds them into another through the ordinary add path. These
    // accessors keep VaultState.inner private while exposing exactly
    // the two operations the copy needs.

    pub(crate) async fn read_decrypted_for_copy(
        &self,
        id: uuid::Uuid,
    ) -> Result<Option<baluard_core::types::Cipher>, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Source vault is not open")?;
        if !handle.is_unlocked() {
            return Err("Source vault is locked. Unlock it first.".into());
        }
        Ok(match handle.ciphers().get_cipher(id) {
            Ok(CipherRead::Decrypted(c)) => Some(*c),
            Ok(CipherRead::Locked(_)) => {
                return Err("Source vault is locked. Unlock it first.".into());
            }
            Err(baluard_core::error::BaluardError::Vault(
                baluard_core::error::VaultError::CipherNotFound(_),
            )) => None,
            Err(e) => return Err(e.to_string()),
        })
    }

    /// S2 IS-3: export a cipher as a one-shot item package for a
    /// contact (address-book lookup by identity signing pubkey, hex).
    /// Returns base64 package file bytes.
    pub async fn export_item_package(
        &self,
        cipher_id: &str,
        contact_pubkey: &str,
    ) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let contact = handle
            .peers()
            .contacts_list()
            .map_err(|e| format!("{e}"))?
            .into_iter()
            .find(|entry| entry.card.identity_signing_pubkey == contact_pubkey)
            .ok_or_else(|| "That person is not in your contacts.".to_string())?;
        let bytes = handle
            .peers()
            .export_item_package(cid, &contact.card)
            .map_err(|e| format!("{e}"))?;
        use base64::Engine as _;
        Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    /// S2 IS-3: open an item package and import the item as a fresh
    /// entry. Returns `{id, sender}`.
    pub async fn import_item_package(&self, package_b64: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let trimmed = package_b64.trim();
        if trimmed.len() > baluard_core::vault::packages::MAX_PACKAGE_FILE_BYTES * 2 {
            return Err("Shared file too large.".to_string());
        }
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| "Not a valid shared file.".to_string())?;
        let (cipher_id, sender) = handle
            .peers_mut()
            .import_item_package(&bytes)
            .map_err(|e| format!("{e}"))?;
        let _ = handle.ciphers().rebuild_tag_index();

        Ok(serde_json::json!({
            "id": cipher_id.to_string(),
            "sender": sender,
        })
        .to_string())
    }

    /// S2 IS-6 contact-key flavor: seal a Login's reveal fields to a
    /// contact. Returns the base64 reveal file.
    pub async fn export_contact_reveal(
        &self,
        cipher_id: &str,
        contact_pubkey: &str,
        expires_at: u64,
        include_totp: bool,
    ) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let contact = handle
            .peers()
            .contacts_list()
            .map_err(|e| format!("{e}"))?
            .into_iter()
            .find(|entry| entry.card.identity_signing_pubkey == contact_pubkey)
            .ok_or_else(|| "That person is not in your contacts.".to_string())?;
        let bytes = handle
            .peers()
            .export_contact_reveal(cid, &contact.card, expires_at, include_totp)
            .map_err(|e| format!("{e}"))?;
        use base64::Engine as _;
        Ok(base64::engine::general_purpose::STANDARD.encode(bytes))
    }

    /// S2 IS-6 passphrase-guest flavor: seal a Login's reveal fields
    /// under an app-generated passphrase. Returns `{reveal, passphrase}`;
    /// the passphrase travels by voice, never beside the file.
    pub async fn export_guest_reveal(
        &self,
        cipher_id: &str,
        expires_at: u64,
        include_totp: bool,
    ) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let (bytes, passphrase) = handle
            .peers()
            .export_guest_reveal(cid, expires_at, include_totp)
            .map_err(|e| format!("{e}"))?;
        use base64::Engine as _;
        Ok(serde_json::json!({
            "reveal": base64::engine::general_purpose::STANDARD.encode(bytes),
            "passphrase": passphrase,
        })
        .to_string())
    }

    /// S2 IS-6: open a contact-key reveal with this vault's identity.
    /// Read-only: nothing is added to the vault. Returns the
    /// [`OpenedReveal`] JSON (TOTP seed never crosses IPC; only the
    /// current code).
    pub async fn open_contact_reveal(&self, reveal_b64: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let trimmed = reveal_b64.trim();
        if trimmed.len() > baluard_core::vault::reveals::MAX_REVEAL_FILE_BYTES * 2 {
            return Err("That file is too large to be a shared item.".to_string());
        }
        use base64::Engine as _;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| "Not a valid shared file.".to_string())?;
        let opened = handle
            .peers()
            .open_contact_reveal(&bytes)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&opened).map_err(|e| format!("{e}"))
    }

    // ── S2 UI wave: address book (contact cards + trust dial) ──

    /// List the address book for the contacts manager. The verification
    /// code rides along so the UI can run the Level 2 code check.
    pub async fn contacts_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard
            .as_ref()
            .ok_or("Vault is locked. Unlock first.".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let rows: Vec<serde_json::Value> = handle
            .peers()
            .contacts_list()
            .map_err(|e| format!("{e}"))?
            .into_iter()
            .map(|entry| {
                serde_json::json!({
                    "display_name": entry.card.display_name,
                    "identity_signing_pubkey": entry.card.identity_signing_pubkey,
                    "has_wrap_key": !entry.card.identity_wrap_pubkey.is_empty(),
                    "trust": entry.trust,
                    "verification_code": entry.card.verification_code(),
                    "updated_at": entry.updated_at,
                })
            })
            .collect();
        Ok(serde_json::json!({ "contacts": rows }).to_string())
    }

    /// Export this device's signed contact card (URL-safe base64 code)
    /// plus its verification code for the Level 2 check.
    pub async fn my_contact_card(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard
            .as_ref()
            .ok_or("Vault is locked. Unlock first.".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let card = handle
            .peers()
            .contact_card_signed()
            .map_err(|e| format!("{e}"))?;
        let code = base64::engine::general_purpose::URL_SAFE
            .encode(serde_json::to_vec(&card).map_err(|e| format!("{e}"))?);
        Ok(serde_json::json!({
            "card": code,
            "verification_code": card.card.verification_code(),
        })
        .to_string())
    }

    /// Import an out-of-band contact card code. The signature is
    /// verified against the card's own identity key; the entry lands at
    /// Channel until the code check. Payload: `{card}`.
    pub async fn contacts_import_card(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let card = v["card"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Missing card in payload".to_string())?;
        let mut guard = self.0.inner.write().await;
        let handle = guard
            .as_mut()
            .ok_or("Vault is locked. Unlock first.".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        VaultState::ensure_managing_device(self.0.vault_path.as_path(), handle.device_id).await?;
        let trust = handle
            .peers_mut()
            .contacts_import_card(card)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "trust": trust }).to_string())
    }

    /// Record the Level 2 code check. Payload:
    /// `{identity_signing_pubkey}`.
    pub async fn contacts_mark_verified(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let pubkey = v["identity_signing_pubkey"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Missing identity_signing_pubkey in payload".to_string())?;
        let mut guard = self.0.inner.write().await;
        let handle = guard
            .as_mut()
            .ok_or("Vault is locked. Unlock first.".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        VaultState::ensure_managing_device(self.0.vault_path.as_path(), handle.device_id).await?;
        handle
            .peers_mut()
            .contacts_mark_verified(pubkey)
            .map_err(|e| format!("{e}"))?;
        Ok("{}".to_string())
    }

    /// Remove a contact from the address book. Payload:
    /// `{identity_signing_pubkey}`. Local dial state only — nothing the
    /// contact already received is affected.
    pub async fn contacts_remove(&self, payload: &str) -> Result<String, String> {
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| format!("{e}"))?;
        let pubkey = v["identity_signing_pubkey"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or("Missing identity_signing_pubkey in payload".to_string())?;
        let mut guard = self.0.inner.write().await;
        let handle = guard
            .as_mut()
            .ok_or("Vault is locked. Unlock first.".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        VaultState::ensure_managing_device(self.0.vault_path.as_path(), handle.device_id).await?;
        handle
            .peers_mut()
            .contacts_remove(pubkey)
            .map_err(|e| format!("{e}"))?;
        Ok("{}".to_string())
    }

    // ── S2 IS-4b: per-recipient outboxes (live mirror) ──

    /// Publish (or re-publish) a cipher into a recipient's outbox
    /// folder. The contact is resolved from the address book by
    /// signing-pubkey hex.
    pub async fn outbox_publish(
        &self,
        outbox_path: &str,
        cipher_id: &str,
        contact_pubkey: &str,
    ) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let contact = handle
            .peers()
            .contacts_list()
            .map_err(|e| format!("{e}"))?
            .into_iter()
            .find(|entry| entry.card.identity_signing_pubkey == contact_pubkey)
            .ok_or_else(|| "That person is not in your contacts.".to_string())?;
        let report = handle
            .peers_mut()
            .outbox_publish(std::path::Path::new(outbox_path), cid, &contact.card)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&report).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_unpublish(
        &self,
        outbox_path: &str,
        cipher_id: &str,
    ) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let report = handle
            .peers_mut()
            .outbox_unpublish(std::path::Path::new(outbox_path), cid)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&report).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_revoke(&self, outbox_path: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        handle
            .peers_mut()
            .outbox_revoke(std::path::Path::new(outbox_path))
            .map_err(|e| format!("{e}"))
    }

    pub async fn outbox_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let rows = handle.peers().outbox_list().map_err(|e| format!("{e}"))?;
        // Content keys stay in the sealed registry; never over IPC.
        let mut json = serde_json::to_value(&rows).map_err(|e| format!("{e}"))?;
        if let Some(arr) = json.as_array_mut() {
            for row in arr {
                if let Some(obj) = row.as_object_mut() {
                    obj.remove("content_key_hex");
                }
            }
        }
        serde_json::to_string(&json).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_link(&self, outbox_path: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let link = handle
            .peers_mut()
            .outbox_link(std::path::Path::new(outbox_path))
            .map_err(|e| format!("{e}"))?;
        // The content key stays in the sealed links file; it never
        // crosses IPC.
        let mut json = serde_json::to_value(&link).map_err(|e| format!("{e}"))?;
        if let Some(obj) = json.as_object_mut() {
            obj.remove("content_key_hex");
        }
        serde_json::to_string(&json).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_links(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let links = handle.peers().outbox_links().map_err(|e| format!("{e}"))?;
        // Strip content keys from the IPC surface (F6: raw symmetric
        // keys must not cross the socket).
        let mut json = serde_json::to_value(&links).map_err(|e| format!("{e}"))?;
        if let Some(arr) = json.as_array_mut() {
            for row in arr {
                if let Some(obj) = row.as_object_mut() {
                    obj.remove("content_key_hex");
                }
            }
        }
        serde_json::to_string(&json).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_forget(&self, outbox_id: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let id = uuid::Uuid::parse_str(outbox_id).map_err(|_| "Invalid outbox ID.".to_string())?;
        handle
            .peers_mut()
            .outbox_forget(id)
            .map_err(|e| format!("{e}"))
    }

    pub async fn outbox_read(&self, outbox_id: &str, cipher_id: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let oid = uuid::Uuid::parse_str(outbox_id).map_err(|_| "Invalid outbox ID.".to_string())?;
        let cid = uuid::Uuid::parse_str(cipher_id).map_err(|_| "Invalid item ID.".to_string())?;
        let opened = handle
            .peers()
            .outbox_read(oid, cid)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&opened).map_err(|e| format!("{e}"))
    }

    pub async fn outbox_entries(&self, outbox_id: &str) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let oid = uuid::Uuid::parse_str(outbox_id).map_err(|_| "Invalid outbox ID.".to_string())?;
        let rows = handle
            .peers()
            .outbox_list_entries(oid)
            .map_err(|e| format!("{e}"))?;
        serde_json::to_string(&rows).map_err(|e| format!("{e}"))
    }

    /// Move a cipher into (or out of) a collection's scoped directory
    /// (plan P5). Admin-agnostic by design: the core refuses writes the
    /// actor has no write scope for, and the vault gate stays the
    /// session unlock.
    pub async fn cipher_set_collection(&self, payload: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked".to_string());
        }
        let parsed: serde_json::Value = serde_json::from_str(payload)
            .map_err(|_| "Invalid cipher assignment JSON".to_string())?;
        let cipher_id = parsed["cipher_id"].as_str().unwrap_or("");
        let collection_raw = parsed.get("collection_id");
        let cid: Option<uuid::Uuid> = match collection_raw {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(x)) if x.is_empty() => None,
            Some(serde_json::Value::String(x)) => Some(
                uuid::Uuid::parse_str(x)
                    .map_err(|_| "That collection id is not valid.".to_string())?,
            ),
            _ => return Err("That collection id is not valid.".to_string()),
        };
        let cipher_id = cipher_id
            .parse::<uuid::Uuid>()
            .map_err(|_| "That entry id is not valid.".to_string())?;
        handle
            .ciphers_mut()
            .assign_cipher_to_collection(cipher_id, cid)
            .map_err(|e| format!("{e}"))?;
        Ok("{}".to_string())
    }

    /// S3-3: on-demand admin sweep (drop expired grants + rotate their
    /// collection keys). Admin-gated in core; this wrapper is the route
    /// surface.
    pub async fn collections_sweep(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let removed = handle
            .spaces_mut()
            .collections_sweep()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "removed": removed.len() }).to_string())
    }

    // ── S3-7a: Space Meta Key groundwork ──
    // Both routes token-gated by the daemon's default-deny gate; the
    // post-success mutation followup ships the store + wraps.

    /// Mint (or idempotently refresh) the SMK store + per-member wraps.
    /// Admin-gated at the core layer.
    pub async fn space_prepare(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let report = handle
            .spaces_mut()
            .space_prepare()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "smk_fresh": report.smk_fresh,
            "wrapped": report.wrapped,
            "missing_wrap_pubkey": report
                .missing_wrap_pubkey
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>(),
        })
        .to_string())
    }

    /// Readiness counts for the Team-shape flip. Admin-gated at the
    /// core layer.
    pub async fn space_status(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let st = handle.spaces().space_status().map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "prepared": st.prepared,
            "wrapped": st.wrapped,
            "missing_wrap_pubkey": st.missing_wrap_pubkey,
            "pending_wrap": st.pending_wrap,
            "flipped": baluard_core::vault::space_meta::shape_flipped(&self.0.vault_path),
            "needs_rotation": st.needs_rotation,
            "purpose": baluard_core::vault::space::read_purpose(&self.0.vault_path).as_str(),
            "is_pair": baluard_core::vault::space::is_pair(&self.0.vault_path),
        })
        .to_string())
    }

    /// Convert a personal vault into a Family Space (admin, mutating).
    pub async fn space_convert_family(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let r = handle
            .spaces_mut()
            .space_convert_to_family()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "already_family": r.already_family,
            "shared_collection_id": r.shared_collection_id.to_string(),
            "kit_phrase": r.kit_phrase,
        })
        .to_string())
    }

    /// S3-7b: flip the vault to team shape (admin, mutating).
    pub async fn space_flip(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let r = handle
            .spaces_mut()
            .space_flip()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "already_flipped": r.already_flipped,
            "files_reencrypted": r.files_reencrypted,
            "keywraps_removed": r.keywraps_removed,
        })
        .to_string())
    }

    /// S3-7b completion: rotate the Root Key on an admin device. The flip
    /// strips member keywraps at HEAD, but pre-flip members' keywraps in
    /// git history still unwrap the CURRENT root until a rotation bumps
    /// it — the flip surface prompts this immediately after a fresh flip.
    /// Admin rank lives in the core op; the quorum gate lives in the
    /// runtime caller (member_set_role / member_set_minor below).
    /// Family-spaces §5: set or clear the guardian-controlled minor
    /// flag on a live member row (admin-only, family vaults only).
    pub async fn member_set_minor(&self, payload: &str) -> Result<(), String> {
        let partial: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let member_id = partial["member_id"]
            .as_str()
            .ok_or("member_id is required")?;
        let minor = partial["minor"]
            .as_bool()
            .ok_or("minor must be a boolean")?;
        let uuid =
            uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member id: {e}"))?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .spaces_mut()
            .member_set_minor(uuid, minor)
            .map_err(|e| e.to_string())
    }

    /// Role change (admin surface). Quorum-gated like the other member
    /// lifecycle ops: the digest binds member id and target role so two
    /// admins confirming the same change approve one ask.
    pub async fn member_set_role(&self, payload: &str) -> Result<String, String> {
        let partial: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let member_id = partial["member_id"]
            .as_str()
            .ok_or("member_id is required")?;
        let role = partial["role"].as_str().ok_or("role is required")?;
        let uuid =
            uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member id: {e}"))?;
        if matches!(role, "owner") {
            return Err("ownership moves via transfer or claim, not a role edit".into());
        }
        let parsed = serde_json::from_value::<baluard_core::vault::members::MemberRole>(
            serde_json::json!(role),
        )
        .map_err(|_| "role must be one of: admin, editor, viewer".to_string())?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        if let Err(e) = handle.spaces().assert_op_quorum(
            "member_role",
            &serde_json::json!({ "member_id": member_id, "to": role }),
        ) {
            drop(guard);
            self.ship_pending_approval().await;
            return Err(e.to_string());
        }
        // BL0128: a demoted admin memorized the Root Key (core rotates
        // root + SMK on the demotion arm) and every CK they could open.
        // Snapshot the openable set and the kit fact BEFORE the role
        // flip tombstones nothing but re-reads the row as non-admin.
        // On an unflipped vault every member holds the Root Key wrap by
        // design, so demotion rotates nothing — the core arm skips the
        // rotation too.
        let flipped = baluard_core::vault::space_meta::shape_flipped(&handle.path);
        let (demote_collections, had_kit) = {
            let was_admin = matches!(
                baluard_core::vault::members::member_file_by_id(&handle.path, uuid)
                    .map(|row| row.role)
                    .unwrap_or(baluard_core::vault::members::MemberRole::Viewer),
                baluard_core::vault::members::MemberRole::Owner
                    | baluard_core::vault::members::MemberRole::Admin
            );
            let demoting = was_admin
                && flipped
                && !matches!(
                    parsed,
                    baluard_core::vault::members::MemberRole::Admin
                );
            let mut collections = if demoting {
                Self::leaver_openable_collections(handle, uuid)?
            } else {
                Vec::new()
            };
            let mut kit = demoting
                && baluard_core::vault::recovery_kit::kit_exists(&handle.path)
                    .map_err(|e| e.to_string())?;
            // Resume any unfinished rotation/kit re-issue from an earlier
            // partial demotion of this member (even when retrying the
            // same non-admin role where member_set_role is a no-op).
            if flipped
                && !matches!(parsed, baluard_core::vault::members::MemberRole::Admin)
                && let Some((pending_cols, pending_kit)) =
                    baluard_core::vault::space_meta::read_demote_rotate_pending(
                        &handle.path,
                        uuid,
                    )
            {
                for cid in pending_cols {
                    if !collections.contains(&cid) {
                        collections.push(cid);
                    }
                }
                kit = kit || pending_kit;
            }
            (collections, kit)
        };
        // M4: persist the pending rotation marker BEFORE member_set_role
        // mutates the member row, and propagate any write error so a
        // failed marker write cannot leave a demotion untracked.
        if !demote_collections.is_empty() || had_kit {
            baluard_core::vault::space_meta::write_demote_rotate_pending(
                &handle.path,
                uuid,
                &demote_collections,
                had_kit,
            )
            .map_err(|e| e.to_string())?;
        }
        let mut result = handle
            .spaces_mut()
            .member_set_role(uuid, parsed)
            .map(|v| v.to_string())
            .map_err(|e| e.to_string())?;
        if !demote_collections.is_empty() || had_kit {
            // The demotion executed; failures surface in the response
            // and cannot abort (same contract as the removal).
            let mut rotation_failed: Vec<String> = Vec::new();
            let mut remaining_collections: Vec<uuid::Uuid> = Vec::new();
            let mut rotated = 0usize;
            for cid in &demote_collections {
                match handle.spaces_mut().collection_rotate_key(*cid, None) {
                    Ok(true) => rotated += 1,
                    Ok(false) => {}
                    Err(e) => {
                        remaining_collections.push(*cid);
                        rotation_failed.push(format!("{cid}: {e}"));
                    }
                }
            }
            let mut kit_phrase = None;
            let mut kit_reissue_failed: Option<String> = None;
            if had_kit {
                match handle.spaces().space_recovery_kit_enable() {
                    Ok(phrase) => kit_phrase = Some(phrase),
                    Err(e) => kit_reissue_failed = Some(e.to_string()),
                }
            }
            if remaining_collections.is_empty() && kit_reissue_failed.is_none() {
                baluard_core::vault::space_meta::clear_demote_rotate_pending(&handle.path, uuid);
            } else {
                let _ = baluard_core::vault::space_meta::write_demote_rotate_pending(
                    &handle.path,
                    uuid,
                    &remaining_collections,
                    kit_reissue_failed.is_some(),
                );
            }
            if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(&result)
                && let Some(obj) = v.as_object_mut()
            {
                obj.insert(
                    "collections_rotated".into(),
                    serde_json::json!(rotated),
                );
                if !rotation_failed.is_empty() {
                    obj.insert("rotation_failed".into(), serde_json::json!(rotation_failed));
                }
                if let Some(p) = kit_phrase {
                    obj.insert("new_kit_phrase".into(), serde_json::Value::String(p));
                }
                if let Some(e) = kit_reissue_failed {
                    obj.insert("kit_reissue_failed".into(), serde_json::Value::String(e));
                }
                result = v.to_string();
            }
        }
        Ok(result)
    }

    /// Family-spaces §2: record the vault's purpose — `org` from a
    /// personal vault (the flip journey's first step) or `family`
    /// through creation only. Core gates both; the route exists so the
    /// flip UI has a single call.
    pub async fn space_set_purpose(&self, payload: &str) -> Result<(), String> {
        let partial: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let purpose = partial["purpose"].as_str().ok_or("purpose is required")?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .spaces_mut()
            .space_set_purpose(purpose)
            .map_err(|e| e.to_string())
    }

    pub async fn space_rotate_root(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        handle
            .keys_mut()
            .rotate_root_key()
            .map_err(|e| e.to_string())?;
        // D78: the autosync coordinator caches the enrollment-proof
        // verifier at activation; rotation invalidates it. Refresh so
        // background pulls accept new-epoch proofs without a relock.
        let enroll_vk = handle.enroll_verify_key();
        drop(guard);
        self.0.autosync.refresh_enroll_vk(enroll_vk).await;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    /// S4-7: kit surfaces (admin, per the core gate). Enable returns the
    /// 24-word phrase exactly once; disable reports whether a kit
    /// existed; status is a plain boolean.
    pub async fn space_kit_enable(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        // The fixed kit threshold may arm an ask; ship it promptly so the
        // co-admin sees it on the next pull (space_migrate precedent).
        match handle.spaces().space_recovery_kit_enable() {
            Ok(phrase) => Ok(serde_json::json!({ "phrase": phrase }).to_string()),
            Err(e) => {
                drop(guard);
                self.ship_pending_approval().await;
                Err(e.to_string())
            }
        }
    }

    pub async fn space_kit_disable(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        match handle.spaces().space_recovery_kit_disable() {
            Ok(removed) => Ok(serde_json::json!({ "removed": removed }).to_string()),
            Err(e) => {
                drop(guard);
                self.ship_pending_approval().await;
                Err(e.to_string())
            }
        }
    }

    // ── Legacy Contact (owner side; core protocol in core::legacy) ──

    /// Attach an already-unlocked contact view handle and mint its
    /// session token. The daemon route owns the allowlist that keeps
    /// the session read-only.
    pub async fn contact_attach(&self, handle: baluard_core::vault::handle::VaultHandle) {
        let _ = self.0.finish_unlock_session(handle).await;
        self.0.mint_session_token().await;
    }

    pub async fn legacy_status(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        crate::legacy::status_json(&self.0.vault_path, handle)
    }

    pub async fn legacy_arm(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        crate::legacy::arm_json(&self.0.vault_path, handle, payload).await
    }

    pub async fn legacy_close(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        crate::legacy::close_json(&self.0.vault_path, handle, payload).await
    }

    pub async fn legacy_resend(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        crate::legacy::resend_json(&self.0.vault_path, handle)
    }

    pub async fn space_kit_status(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let enabled = handle
            .spaces()
            .space_recovery_kit_status()
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "enabled": enabled }).to_string())
    }

    /// S3-8: move this vault's sync to a new remote (admin-only). The
    /// announcement lands on the old remote, origin re-points, and the
    /// full history pushes to the new address; every device follows on
    /// its next pull (the engine applies the announcement before each
    /// fetch). Blocking git work runs in spawn_blocking per the sync
    /// rules; the cycle holds the vault write lock so autosync cannot
    /// interleave a second cycle.
    pub async fn space_migrate(&self, payload: &str) -> Result<String, String> {
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|_| "Invalid migration payload".to_string())?;
        let new_url = parsed["clone_url"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .ok_or("Missing clone_url".to_string())?;

        // Admin gate: managing-device check with the legacy founder
        // equivalence (no member directory = admin). Mirrors the gate
        // every other admin surface uses.
        {
            let guard = self.0.inner.read().await;
            let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
            if !handle.is_unlocked() {
                return Err("Vault is locked. Unlock first.".into());
            }
            let device_id = handle.device_id;
            let members_dir = self
                .0
                .vault_path
                .join(baluard_core::vault::members::MEMBERS_DIR);
            if members_dir.exists() {
                match baluard_core::vault::members::member_role_for_device(
                    &self.0.vault_path,
                    device_id,
                ) {
                    Some(baluard_core::vault::members::MemberRole::Owner)
                    | Some(baluard_core::vault::members::MemberRole::Admin) => {}
                    _ => {
                        return Err(
                            "Only a manager of this space can move its sync address.".into()
                        );
                    }
                }
            }
            // §6.5 quorum_admin_ops: above the default threshold, moving
            // the sync address needs a second admin's confirmation. The
            // digest binds the TRIMMED url only, so two admins spelling
            // the same move differently still approve one ask.
            let gate = handle.spaces().assert_op_quorum(
                "space_migrate",
                &serde_json::json!({ "clone_url": new_url }),
            );
            if let Err(e) = gate {
                drop(guard);
                self.ship_pending_approval().await;
                return Err(e.to_string());
            }
        }

        let vault_path = self.0.vault_path.clone();
        let (device_id_str, devkey_seal) = {
            let g = self.0.inner.read().await;
            let handle = g.as_ref().ok_or("Vault not opened".to_string())?;
            (handle.device_id.to_string(), handle.devkey_seal())
        };
        let device_id_for_pull = device_id_str.clone();
        // Hold cycle_lock_guard so autosync background pulls and debounce pushes
        // cannot run concurrently while migration rewires git configuration.
        let _cycle = self.0.autosync.cycle_lock_guard().await;
        let report = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(
                move || -> Result<baluard_core::sync::engine::RemoteMigrateReport, String> {
                    let engine = baluard_core::sync::engine::SyncEngine::new(
                        &vault_path,
                        &device_id_str,
                        devkey_seal.as_deref(),
                    );
                    let repo = engine.open_repo().map_err(|e| format!("open repo: {e}"))?;
                    engine
                        .migrate_remote(&repo, &new_url)
                        .map_err(|e| e.to_string())
                },
            ),
        )
        .await
        .map_err(|_| "remote migration timed out".to_string())?
        .map_err(|e| format!("migration task join: {e}"))??;

        // The autosync coordinator's push bookkeeping points at the old
        // head log; a nudge keeps the next cycle coherent.
        self.0.autosync.pull_now(device_id_for_pull).await;
        Ok(serde_json::json!({
            "migrated": true,
            "from": report.from,
            "to": report.to,
        })
        .to_string())
    }

    /// S3-8: current sync-address status — the live origin URL, the
    /// announced URL (if a migration pointer is committed), whether
    /// they agree, and whether the current device is a manager. Keyless
    /// reads; unlocked guard keeps the surface consistent with the
    /// other sync views.
    pub async fn space_remote(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let device_id = handle.device_id;
        let members_dir = self
            .0
            .vault_path
            .join(baluard_core::vault::members::MEMBERS_DIR);
        let is_manager = if members_dir.exists() {
            matches!(
                baluard_core::vault::members::member_role_for_device(&self.0.vault_path, device_id),
                Some(baluard_core::vault::members::MemberRole::Owner)
                    | Some(baluard_core::vault::members::MemberRole::Admin)
            )
        } else {
            true
        };
        let vault_path = self.0.vault_path.clone();
        let (origin, announced) = tokio::task::spawn_blocking(
            move || -> Result<(Option<String>, Option<String>), String> {
                let engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id.to_string(),
                    None,
                );
                let origin = engine.open_repo().ok().and_then(|repo| {
                    repo.find_remote("origin")
                        .ok()
                        .and_then(|r| r.url().ok().map(|s| s.to_string()))
                });
                let announced = baluard_core::sync::engine::read_remote_announcement(&vault_path);
                Ok((origin, announced))
            },
        )
        .await
        .map_err(|e| format!("status task join: {e}"))??;
        Ok(serde_json::json!({
            "origin": origin,
            "announced": announced,
            "pending_follow": announced.is_some() && announced != origin,
            "is_manager": is_manager,
        })
        .to_string())
    }

    // ── S3-9: Space settings (§6.5 foundation knobs) ──

    /// Read the Space policy knobs. Unlocked-gated: settings.enc.
    pub async fn space_settings_get(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let s = handle.get_settings().map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({
            "space_invite_authority": if s.space_invite_authority
                == baluard_core::vault::manifest::InviteAuthority::Owners
            {
                "owners"
            } else {
                "admins"
            },
            "allow_viewer_export": s.allow_viewer_export,
            "guest_enabled": s.guest_enabled == Some(true),
            "trash_policy": if s.trash_policy
                == baluard_core::vault::manifest::TrashPolicy::AdminsOnly
            {
                "admins_only"
            } else {
                "write_scope_can_trash"
            },
            // Exhaustive on purpose: a future variant must be rendered
            // here, never silently stringified as the default.
            "restore_policy": match s.restore_policy {
                baluard_core::vault::manifest::RestorePolicy::AdminsOnly => "admins_only",
            },
            "join_approval": match s.join_approval {
                baluard_core::vault::manifest::JoinApproval::Manual => "manual",
                baluard_core::vault::manifest::JoinApproval::Code => "code",
            },
            // None and Some(1) both render as the default: one admin.
            "personal_merge": s.personal_merge,
            "quorum_admin_ops": s.quorum_admin_ops.unwrap_or(1).max(1),
            "default_add_collection": s.default_add_collection.map(|u| u.to_string()),
            "collection_create_authority": match s.collection_create_authority {
                baluard_core::vault::manifest::CollectionCreateAuthority::Admins => "admins",
                baluard_core::vault::manifest::CollectionCreateAuthority::Editors => "editors",
            },
        })
        .to_string())
    }

    /// Write Space policy knobs (partial). Admin-gated: owner/admin, with
    /// the legacy no-member-directory founder equivalence. Unknown payload
    /// keys are ignored (settings.set convention).
    pub async fn space_settings_set(&self, payload: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let members_dir = self
            .0
            .vault_path
            .join(baluard_core::vault::members::MEMBERS_DIR);
        let allowed = if !members_dir.exists() {
            true // legacy personal vault: the founder manages
        } else {
            matches!(
                baluard_core::vault::members::member_role_for_device(
                    &self.0.vault_path,
                    handle.device_id
                ),
                Some(baluard_core::vault::members::MemberRole::Owner)
                    | Some(baluard_core::vault::members::MemberRole::Admin)
            )
        };
        if !allowed {
            return Err("Only the owner or an admin can change space settings.".into());
        }
        let partial: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let mut settings = handle.get_settings().map_err(|e| format!("{e}"))?;
        if let Some(v) = partial.get("space_invite_authority") {
            let s = v
                .as_str()
                .ok_or("space_invite_authority must be a string")?;
            settings.space_invite_authority = match s {
                "admins" => baluard_core::vault::manifest::InviteAuthority::Admins,
                "owners" => baluard_core::vault::manifest::InviteAuthority::Owners,
                _ => return Err("space_invite_authority must be admins or owners".into()),
            };
        }
        if let Some(v) = partial.get("allow_viewer_export") {
            settings.allow_viewer_export =
                v.as_bool().ok_or("allow_viewer_export must be a boolean")?;
        }
        if let Some(v) = partial.get("guest_enabled") {
            settings.guest_enabled = Some(v.as_bool().ok_or("guest_enabled must be a boolean")?);
        }
        if let Some(v) = partial.get("trash_policy") {
            let s = v.as_str().ok_or("trash_policy must be a string")?;
            settings.trash_policy = match s {
                "write_scope_can_trash" => {
                    baluard_core::vault::manifest::TrashPolicy::WriteScopeCanTrash
                }
                "admins_only" => baluard_core::vault::manifest::TrashPolicy::AdminsOnly,
                _ => return Err("trash_policy must be write_scope_can_trash or admins_only".into()),
            };
        }
        if let Some(v) = partial.get("restore_policy") {
            let s = v.as_str().ok_or("restore_policy must be a string")?;
            settings.restore_policy = match s {
                "admins_only" => baluard_core::vault::manifest::RestorePolicy::AdminsOnly,
                _ => return Err("restore_policy must be admins_only".into()),
            };
        }
        if let Some(v) = partial.get("join_approval") {
            let s = v.as_str().ok_or("join_approval must be a string")?;
            settings.join_approval = match s {
                "manual" => baluard_core::vault::manifest::JoinApproval::Manual,
                "code" => baluard_core::vault::manifest::JoinApproval::Code,
                _ => return Err("join_approval must be manual or code".into()),
            };
        }
        if let Some(v) = partial.get("personal_merge") {
            let b = v.as_bool().ok_or("personal_merge must be a boolean")?;
            settings.personal_merge = Some(b);
        }
        if let Some(v) = partial.get("quorum_admin_ops") {
            // A number below the JSON parse; bools/strings refuse. 1 and
            // absent both mean the default; 2..=5 raise the threshold.
            let n = v.as_u64().ok_or("quorum_admin_ops must be a number")?;
            if !(1..=5).contains(&n) {
                return Err("quorum_admin_ops must be between 1 and 5".into());
            }
            // S4-3 ratchet: lowering the threshold is itself sensitive
            // and is gated at the CURRENT threshold. The knob on disk
            // still holds the old value (the save happens below), so
            // quorum_gate evaluates at the live bar; a genuine lowering
            // always demands >= 2 approvals. Raising stays instant.
            let current = settings.quorum_admin_ops.unwrap_or(1).max(1);
            if (n as u8) < current
                && let Err(e) = handle
                    .spaces()
                    .assert_op_quorum("quorum_lower", &serde_json::json!({ "to": n }))
            {
                drop(guard);
                self.ship_pending_approval().await;
                return Err(e.to_string());
            }
            settings.quorum_admin_ops = Some(n as u8);
        }
        if let Some(v) = partial.get("default_add_collection") {
            // Family-spaces step 8c: the guardian-designated member
            // filing default. A UUID string; it must name a collection
            // that exists (admins fix it by setting a new one).
            let s = v
                .as_str()
                .ok_or("default_add_collection must be a UUID string")?;
            let id = uuid::Uuid::parse_str(s)
                .map_err(|_| "default_add_collection must be a UUID string".to_string())?;
            if !handle
                .spaces()
                .collections_list()
                .map_err(|e| e.to_string())?
                .iter()
                .any(|(cid, _, _)| *cid == id)
            {
                return Err("default_add_collection names no collection in this vault".into());
            }
            settings.default_add_collection = Some(id);
        }
        if let Some(v) = partial.get("collection_create_authority") {
            let s = v
                .as_str()
                .ok_or("collection_create_authority must be a string")?;
            settings.collection_create_authority = match s {
                "admins" => baluard_core::vault::manifest::CollectionCreateAuthority::Admins,
                "editors" => baluard_core::vault::manifest::CollectionCreateAuthority::Editors,
                _ => return Err("collection_create_authority must be admins or editors".into()),
            };
        }
        handle
            .save_settings(&settings)
            .map_err(|e| format!("{e}"))?;
        // The merge cache must not wait for the next unlock: a ceiling
        // change mid-session is visible to eligibility the moment the
        // save lands (ADR 0098: refreshed at every unlock
        // AND settings pull). Same best-effort contract as unlock.
        let ceiling =
            baluard_core::vault::space::effective_personal_merge(&settings, &self.0.vault_path);
        if let Ok(mut reg) = baluard_core::vault::registry::VaultRegistry::load_locked()
            && let Some(slug) = reg.slug_for_path(&self.0.vault_path)
            && reg.set_merge_cache(&slug, ceiling).is_ok()
        {
            let _ = reg.save_locked();
        }
        self.0.autosync.nudge(handle.device_id.to_string()).await;
        Ok(())
    }

    // ── S3-6: request-access JIT ──
    // All routes token-gated by the daemon's default-deny gate; the
    // mutating ones ride COVER_MUTATION_ACTIONS so autosync ships the
    // artifacts.

    /// Pending sensitive-op approvals (§6.5 quorum_admin_ops). Admin
    /// surface: every admin device sees the asks awaiting confirmation.
    pub async fn approvals_pending(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let rows = handle.spaces().pending_op_approvals();
        Ok(serde_json::json!({ "pending": rows }).to_string())
    }

    /// Access review (S4-4): the aggregated who-can-see-what report.
    /// Read-only; the core gate refuses non-admins in plain language.
    pub async fn access_review(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let report = handle.spaces().access_review().map_err(|e| e.to_string())?;
        Ok(report.to_string())
    }

    /// S4-5: the derived activity timeline (newest-first), admin-gated
    /// in the handle like the access review.
    pub async fn activity_timeline(&self, limit: u64) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let feed = handle
            .spaces()
            .activity_timeline(limit.clamp(1, 500) as usize)
            .map_err(|e| e.to_string())?;
        Ok(feed.to_string())
    }

    /// Advisory org policies (S4-6): publish or clear (empty map).
    /// The core gate refuses non-admins in plain language.
    pub async fn policies_set(&self, payload: &str) -> Result<(), String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
        let map = parsed
            .as_object()
            .ok_or("The payload must be an object of policy recommendations.")?
            .clone();
        handle.spaces().policies_set(map).map_err(|e| e.to_string())
    }

    /// Advisory org policies (S4-6): read what is published. Any
    /// unlocked device may read; no keys involved. Empty object when
    /// nothing is published.
    pub async fn policies_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened")?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let published = handle.spaces().policies_list().map_err(|e| e.to_string())?;
        let policies = published
            .and_then(|v| v.get("policies").cloned())
            .unwrap_or_else(|| serde_json::json!({}));
        Ok(serde_json::json!({ "policies": policies }).to_string())
    }

    /// A quorum refusal just wrote (or matched) a pending record on
    /// THIS device. The ask only matters if the other admins ever see
    /// it, so ship it with a best-effort signed sync cycle (commit →
    /// pull → push). Silent on failure: the record stays on disk and
    /// the next successful sync carries it.
    async fn ship_pending_approval(&self) {
        if baluard_core::vault::approvals::list_pending(&self.0.vault_path).is_empty() {
            return;
        }
        // A pending storage cleanup pauses pushes: this ship would
        // otherwise republish the stale blob copies the cleanup removed.
        // Best-effort by contract; the next gated route or cycle refuses
        // loudly, so a silent skip here is safe.
        if self.0.autosync.ensure_line_synced().await.is_err() {
            return;
        }
        let cycle_guard = self.0.autosync.cycle_lock_owned().await;
        if self.0.autosync.is_paused().await {
            return;
        }
        let vault_path = self.0.vault_path.clone();
        let (device_id, seal, enroll_vk) = {
            let g = self.0.inner.read().await;
            match g.as_ref() {
                Some(h) if h.is_unlocked() => (
                    h.device_id.to_string(),
                    h.devkey_seal(),
                    h.enroll_verify_key(),
                ),
                _ => return,
            }
        };
        let outcome = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || {
                let _cycle = cycle_guard;
                let mut engine = baluard_core::sync::engine::SyncEngine::new(
                    &vault_path,
                    &device_id,
                    seal.as_deref(),
                );
                if let Some(vk) = enroll_vk {
                    engine = engine.with_enroll_verify_key(vk);
                }
                if let Ok(repo) = engine.open_repo()
                    && let Ok(baluard_core::sync::engine::SyncCycleOutcome::NeedsDecision {
                        pending,
                    }) = engine.run_sync_cycle_with_resolver(&repo, &mut |_| {
                        baluard_core::sync::engine::ConflictResolution::Pause
                    })
                {
                    return Some(pending);
                }
                None
            }),
        )
        .await;
        if let Ok(Ok(Some(pending))) = outcome {
            self.0.autosync.pause_for_conflicts(pending).await;
        }
    }

    /// Member side: submit a JIT ask for collection access.
    pub async fn collection_request_access(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let id = v["collection_id"]
            .as_str()
            .ok_or("Missing collection_id in payload")?;
        let collection_id =
            uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid collection_id: {e}"))?;
        let access = Self::parse_request_access(&v)?;
        let note = v["note"].as_str().unwrap_or("");
        let request_id = handle
            .spaces_mut()
            .collection_access_request(collection_id, access, note)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "request_id": request_id.to_string() }).to_string())
    }

    /// Fail closed on a mistyped access: an unknown string must never
    /// silently become a write seat (the S3-4 parsing rule).
    fn parse_request_access(
        v: &serde_json::Value,
    ) -> Result<baluard_core::vault::collections::CollectionAccess, String> {
        match v["access"].as_str() {
            Some("read") => Ok(baluard_core::vault::collections::CollectionAccess::Read),
            Some("write") => Ok(baluard_core::vault::collections::CollectionAccess::Write),
            _ => Err("'access' must be \"read\" or \"write\"".into()),
        }
    }

    /// Member side: the caller's own pending asks.
    pub async fn collection_requests_mine(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let rows: Vec<serde_json::Value> = handle
            .spaces()
            .my_access_requests()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.id.to_string(),
                    "collection_id": r.collection_id.to_string(),
                    "access": r.access,
                    "created_at": r.created_at,
                })
            })
            .collect();
        Ok(serde_json::json!({ "requests": rows }).to_string())
    }

    /// Member side: withdraw one of the caller's own pending asks.
    pub async fn collection_requests_withdraw(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let id = v["request_id"]
            .as_str()
            .ok_or("Missing request_id in payload")?;
        let request_id =
            uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid request_id: {e}"))?;
        handle
            .spaces_mut()
            .withdraw_access_request(request_id)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "withdrawn": true }).to_string())
    }

    /// Admin side: the decrypted inbox plus the inert-file count.
    pub async fn collection_requests_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let (rows, malformed) = handle
            .spaces()
            .access_requests_inbox()
            .map_err(|e| e.to_string())?;
        let rows: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "request_id": r.request_id.to_string(),
                    "requester_member_id": r.requester_member_id.to_string(),
                    "requester_name": r.requester_name,
                    "collection_id": r.collection_id.to_string(),
                    "collection_name": r.collection_name,
                    "access": r.access,
                    "note": r.note,
                    "created_at": r.created_at,
                })
            })
            .collect();
        Ok(serde_json::json!({ "requests": rows, "malformed": malformed }).to_string())
    }

    /// Admin side: approve a JIT ask. Optional access override + expiry
    /// are the admin's decision; collection and requester come from the
    /// sealed ask.
    pub async fn collection_requests_approve(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let rid = v["request_id"]
            .as_str()
            .ok_or("Missing request_id in payload")?;
        let request_id =
            uuid::Uuid::parse_str(rid).map_err(|e| format!("Invalid request_id: {e}"))?;
        let mid = v["requester_member_id"]
            .as_str()
            .ok_or("Missing requester_member_id in payload")?;
        let requester_member_id =
            uuid::Uuid::parse_str(mid).map_err(|e| format!("Invalid requester_member_id: {e}"))?;
        let access = match v.get("access") {
            None | Some(serde_json::Value::Null) => None,
            Some(_) => Some(Self::parse_request_access(&v)?),
        };
        // A present-but-mistyped expiry must refuse, not silently become
        // "no expiry" (permanent access).
        let expires_at = match v.get("expires_at") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::Number(n)) => Some(
                n.as_u64()
                    .ok_or("'expires_at' must be a whole number of unix seconds.")?,
            ),
            Some(_) => return Err("'expires_at' must be a whole number of unix seconds.".into()),
        };
        let row = handle
            .spaces_mut()
            .approve_access_request(requester_member_id, request_id, access, expires_at)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({
            "approved": true,
            "request_id": row.request_id.to_string(),
            "requester_member_id": row.requester_member_id.to_string(),
            "requester_name": row.requester_name,
            "collection_id": row.collection_id.to_string(),
            "collection_name": row.collection_name,
            "access": row.access,
        })
        .to_string())
    }

    /// Admin side: deny a JIT ask (consume it, grant nothing).
    pub async fn collection_requests_deny(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let rid = v["request_id"]
            .as_str()
            .ok_or("Missing request_id in payload")?;
        let request_id =
            uuid::Uuid::parse_str(rid).map_err(|e| format!("Invalid request_id: {e}"))?;
        let mid = v["requester_member_id"]
            .as_str()
            .ok_or("Missing requester_member_id in payload")?;
        let requester_member_id =
            uuid::Uuid::parse_str(mid).map_err(|e| format!("Invalid requester_member_id: {e}"))?;
        handle
            .spaces_mut()
            .deny_access_request(requester_member_id, request_id)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "denied": true }).to_string())
    }

    /// Admin side: publish (or replace/clear) the plaintext catalog.
    pub async fn collection_catalog_set(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let mut entries = Vec::new();
        match v.get("entries") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Array(rows)) => {
                for row in rows {
                    let cid = row["collection_id"]
                        .as_str()
                        .ok_or("'entries[].collection_id' must be a string UUID.")?;
                    let collection_id = uuid::Uuid::parse_str(cid).map_err(|_| {
                        "'entries[].collection_id' must be a string UUID.".to_string()
                    })?;
                    let name = row["name"]
                        .as_str()
                        .ok_or("'entries[].name' must be a string.")?;
                    entries.push(baluard_core::vault::access_requests::CatalogEntry {
                        collection_id,
                        name: name.to_string(),
                    });
                }
            }
            Some(_) => return Err("'entries' must be a list of catalog rows.".into()),
        }
        handle
            .spaces_mut()
            .catalog_publish(entries)
            .map_err(|e| e.to_string())?;
        Ok(serde_json::json!({ "published": true }).to_string())
    }

    /// Any member: the catalog as requesters see it (empty when
    /// unpublished).
    pub async fn collection_catalog_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".into());
        }
        let rows: Vec<serde_json::Value> = handle
            .spaces()
            .catalog_entries()
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|e| {
                serde_json::json!({
                    "collection_id": e.collection_id.to_string(),
                    "name": e.name,
                })
            })
            .collect();
        Ok(serde_json::json!({ "catalog": rows }).to_string())
    }

    /// Whether this device manages the space (holds the Root Key).
    /// The precise admin marker: collections_list branches on it, and
    /// unlike counting admin rows it holds for zero-collection vaults.
    /// This device's member role, role-gated surfaces' source of truth.
    /// Personal vaults (no member directory) are "owner" — the founder
    /// manages. Flipped vaults: the row's role, even though admins hold
    /// no Root Key there (isAdminDevice stays the key-holding signal).
    pub async fn my_role(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let members_dir = self.0.vault_path.join("meta").join("members");
        if !members_dir.is_dir() {
            return Ok("owner".to_string());
        }
        Ok(baluard_core::vault::members::member_role_for_device(
            &self.0.vault_path,
            handle.device_id,
        )
        .map(|r| format!("{r:?}").to_lowercase())
        .unwrap_or_else(|| "owner".to_string()))
    }

    pub async fn is_admin_device(&self) -> Result<bool, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        Ok(handle.holds_root())
    }

    /// Removal-notice check: does THIS device look removed from the
    /// Space? Two signals, strongest first: a local tombstone (the own
    /// member row on disk carries removed/reset — the removal commit
    /// reached this clone before access died) is CONFIRMED; a streak of
    /// consecutive access-denied syncs (the provider seat was struck) is
    /// PROBABLE. Personal vaults (no meta/members) are always none.
    /// Keyless and read-only — the session-token gate is the only guard,
    /// and the answer leaks nothing but a status word.
    pub async fn removal_notice(&self) -> Result<String, String> {
        let members_dir = self.0.vault_path.join("meta").join("members");
        if !members_dir.is_dir() {
            // Personal vault: no membership, nothing to be removed from.
            return Ok(serde_json::json!({ "status": "none" }).to_string());
        }
        let device = uuid::Uuid::parse_str(&self.0.device_id().await)
            .map_err(|_| "device identity is not a uuid".to_string())?;
        // Deterministic own-row resolution (review F5): a device can carry
        // a binding to a tombstoned row AND to a live successor row (reset
        // plus same-device re-enrollment), and read_dir order must never
        // decide the answer. Scan every member row bound to this device;
        // liveness wins, otherwise the tombstone kind names the reason.
        let mut bound_live = false;
        let mut bound_tombstone: Option<&'static str> = None;
        if let Ok(rows) = std::fs::read_dir(&members_dir) {
            for entry in rows.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let binding = path
                    .parent()
                    .map(|p| {
                        p.join(stem)
                            .join("devices")
                            .join(format!("{device}.json"))
                            .is_file()
                    })
                    .unwrap_or(false);
                if !binding {
                    continue;
                }
                let row: Option<baluard_core::vault::members::MemberFile> = std::fs::read(&path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok());
                let Some(row) = row else { continue };
                if row.removed.is_some() || row.reset.is_some() {
                    // The removal (or reset) commit reached this clone:
                    // confirmed, no guessing needed. Reset keeps its own
                    // reason so the copy can say reset, not removed (F8).
                    bound_tombstone = Some(if row.removed.is_some() {
                        "local-tombstone"
                    } else {
                        "local-reset"
                    });
                } else {
                    bound_live = true;
                }
            }
        }
        if !bound_live && let Some(reason) = bound_tombstone {
            return Ok(serde_json::json!({ "status": "removed", "reason": reason }).to_string());
        }
        let streak = self.0.autosync.status().await.access_denied_streak;
        if streak >= crate::autosync::ACCESS_DENIED_STREAK_FOR_REMOVAL {
            return Ok(serde_json::json!({
                "status": "probable",
                "reason": "persistent-auth-failures",
                "streak": streak,
            })
            .to_string());
        }
        Ok(serde_json::json!({ "status": "none" }).to_string())
    }

    /// Mint a collection (admin-gated).
    pub async fn collection_create(&self, name: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let id = handle
            .spaces_mut()
            .collection_create(name)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "id": id.to_string() }).to_string())
    }

    pub async fn collections_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        // S3-7c / 4.8: one route, role-aware output. Admins get every
        // collection with the full grant table; members get only what
        // they can open (names via their grant wrap). `access: "admin"`
        // marks the managing side so the UI can gate controls.
        let mut rows: Vec<serde_json::Value> = Vec::new();
        if handle.holds_root() {
            for (id, name, grants) in handle
                .spaces()
                .collections_list()
                .map_err(|e| format!("{e}"))?
            {
                rows.push(serde_json::json!({
                    "id": id.to_string(),
                    "name": name,
                    "access": "admin",
                    "expires_at": null,
                    "grants": grants.iter().map(|g| serde_json::json!({
                        "kind": match g.target {
                            baluard_core::vault::collections::GrantTarget::Member { .. } => "member",
                            baluard_core::vault::collections::GrantTarget::Group { .. } => "group",
                        },
                        "id": match g.target {
                            baluard_core::vault::collections::GrantTarget::Member { id } => id.to_string(),
                            baluard_core::vault::collections::GrantTarget::Group { id } => id.to_string(),
                        },
                        "access": g.access,
                        "expires_at": g.expires_at,
                    })).collect::<Vec<_>>(),
                }));
            }
        } else {
            for r in handle
                .spaces()
                .my_collections_list()
                .map_err(|e| format!("{e}"))?
            {
                rows.push(serde_json::json!({
                    "id": r.collection_id.to_string(),
                    "name": r.name,
                    "access": r.access,
                    "expires_at": r.expires_at,
                }));
            }
        }
        Ok(serde_json::json!({ "collections": rows }).to_string())
    }

    /// S3-4: role templates. Create parses {name, role, grants:
    /// [{collection_id, access, expires_in_days?}]} with a fail-closed
    /// role parse (same discipline as members.invite).
    pub async fn templates_create(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let v: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
        let name = v["name"].as_str().unwrap_or_default().trim();
        let role = match v["role"].as_str() {
            Some("admin") => baluard_core::vault::members::MemberRole::Admin,
            Some("editor") => baluard_core::vault::members::MemberRole::Editor,
            Some("viewer") => baluard_core::vault::members::MemberRole::Viewer,
            _ => {
                return Err(
                    "invalid or missing 'role'; expected 'admin', 'editor', or 'viewer'".into(),
                );
            }
        };
        let mut grants = Vec::new();
        // Present-but-mistyped refuses (fail closed); absent means a
        // role-only template with no grants.
        match v.get("grants") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::Array(rows)) => {
                for row in rows {
                    let collection_id = row["collection_id"]
                        .as_str()
                        .and_then(|s| uuid::Uuid::parse_str(s).ok())
                        .ok_or("invalid 'grants[].collection_id'; expected a UUID")?;
                    let access = match row["access"].as_str() {
                        Some("read") => baluard_core::vault::collections::CollectionAccess::Read,
                        Some("write") => baluard_core::vault::collections::CollectionAccess::Write,
                        Some("manage") => {
                            baluard_core::vault::collections::CollectionAccess::Manage
                        }
                        _ => {
                            return Err(
                                "invalid 'grants[].access'; expected 'read', 'write', or 'manage'"
                                    .into(),
                            );
                        }
                    };
                    // A negative or non-integer value must refuse, not
                    // silently become "no expiry" (permanent access).
                    let expires_in_days = match row.get("expires_in_days") {
                        None | Some(serde_json::Value::Null) => None,
                        Some(serde_json::Value::Number(n)) => {
                            let days = n.as_u64().ok_or(
                                "'grants[].expires_in_days' must be a whole number of days.",
                            )?;
                            if days > u32::MAX as u64 {
                                return Err("'grants[].expires_in_days' is too large.".into());
                            }
                            Some(days as u32)
                        }
                        Some(_) => {
                            return Err(
                                "'grants[].expires_in_days' must be a whole number of days.".into(),
                            );
                        }
                    };
                    grants.push(baluard_core::vault::templates::TemplateGrant {
                        collection_id,
                        access,
                        expires_in_days,
                    });
                }
            }
            Some(_) => return Err("'grants' must be a list of collection entries.".into()),
        }
        let t = handle
            .peers_mut()
            .template_create(name, role, grants)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({
            "id": t.id.to_string(),
            "name": t.name,
            "role": t.role,
            "grants": t.grants.iter().map(|g| serde_json::json!({
                "collection_id": g.collection_id.to_string(),
                "access": g.access,
                "expires_in_days": g.expires_in_days,
            })).collect::<Vec<_>>(),
        })
        .to_string())
    }

    pub async fn templates_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let rows: Vec<serde_json::Value> = handle
            .peers()
            .templates_list()
            .map_err(|e| format!("{e}"))?
            .into_iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id.to_string(),
                    "name": t.name,
                    "role": t.role,
                    "grants": t.grants.iter().map(|g| serde_json::json!({
                        "collection_id": g.collection_id.to_string(),
                        "access": g.access,
                        "expires_in_days": g.expires_in_days,
                    })).collect::<Vec<_>>(),
                    "created_at": t.created_at,
                })
            })
            .collect();
        Ok(serde_json::json!({ "templates": rows }).to_string())
    }

    pub async fn template_delete(&self, template_id: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let id = uuid::Uuid::parse_str(template_id)
            .map_err(|_| "That template id is not valid.".to_string())?;
        handle
            .peers_mut()
            .template_delete(id)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "deleted": true }).to_string())
    }

    pub async fn collection_rename(&self, id: &str, name: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let uuid = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid collection id: {e}"))?;
        handle
            .spaces_mut()
            .collection_rename(uuid, name)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn collection_delete(&self, id: &str) -> Result<String, String> {
        self.0.autosync.ensure_line_synced().await?;
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let uuid = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid collection id: {e}"))?;
        handle
            .spaces_mut()
            .collection_delete(uuid)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn collection_grant(
        &self,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let uuid = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid collection id: {e}"))?;
        // The target names a member or a group (S4-2): {kind: member|group,
        // target_id}. member_id stays accepted as a member shorthand.
        // "id" remains the collection id everywhere in collections.*.
        let target: baluard_core::vault::collections::GrantTarget = if let Some(kind) =
            payload["kind"].as_str()
        {
            let tid = payload["target_id"]
                .as_str()
                .ok_or("Missing target_id in payload")?;
            let tid = uuid::Uuid::parse_str(tid).map_err(|e| format!("Invalid target_id: {e}"))?;
            match kind {
                "member" => baluard_core::vault::collections::GrantTarget::Member { id: tid },
                "group" => baluard_core::vault::collections::GrantTarget::Group { id: tid },
                other => return Err(format!("Invalid target kind: {other}")),
            }
        } else {
            let member_id = payload["member_id"]
                .as_str()
                .ok_or("Missing member_id in payload")?;
            let member =
                uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member_id: {e}"))?;
            baluard_core::vault::collections::GrantTarget::Member { id: member }
        };
        let access: baluard_core::vault::collections::CollectionAccess =
            serde_json::from_value(payload["access"].clone())
                .map_err(|e| format!("Invalid access: {e}"))?;
        let expires_at = payload["expires_at"].as_u64();
        handle
            .spaces_mut()
            .collection_grant(uuid, target, access, expires_at)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn collection_revoke(
        &self,
        id: &str,
        payload: &serde_json::Value,
    ) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let uuid = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid collection id: {e}"))?;
        let target: baluard_core::vault::collections::GrantTarget = if let Some(kind) =
            payload["kind"].as_str()
        {
            let tid = payload["target_id"]
                .as_str()
                .ok_or("Missing target_id in payload")?;
            let tid = uuid::Uuid::parse_str(tid).map_err(|e| format!("Invalid target_id: {e}"))?;
            match kind {
                "member" => baluard_core::vault::collections::GrantTarget::Member { id: tid },
                "group" => baluard_core::vault::collections::GrantTarget::Group { id: tid },
                other => return Err(format!("Invalid target kind: {other}")),
            }
        } else {
            let member_id = payload["member_id"]
                .as_str()
                .ok_or("Missing member_id in payload")?;
            let member =
                uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member_id: {e}"))?;
            baluard_core::vault::collections::GrantTarget::Member { id: member }
        };
        handle
            .spaces_mut()
            .collection_revoke(uuid, target)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    // ── Groups (S4-2) ──

    pub async fn groups_list(&self) -> Result<String, String> {
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let rows = handle.spaces().groups_list().map_err(|e| format!("{e}"))?;
        let groups: Vec<serde_json::Value> = rows
            .into_iter()
            .map(|(id, name, members)| {
                serde_json::json!({
                    "id": id.to_string(),
                    "name": name,
                    "members": members.iter().map(|m| m.to_string()).collect::<Vec<_>>(),
                })
            })
            .collect();
        Ok(serde_json::json!({ "groups": groups }).to_string())
    }

    pub async fn group_create(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        let name = parsed["name"].as_str().ok_or("Missing name in payload")?;
        let id = handle
            .spaces_mut()
            .group_create(name)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "id": id.to_string() }).to_string())
    }

    pub async fn group_rename(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        let id = parsed["id"].as_str().ok_or("Missing id in payload")?;
        let id = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid id: {e}"))?;
        let name = parsed["name"].as_str().ok_or("Missing name in payload")?;
        handle
            .spaces_mut()
            .group_rename(id, name)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn group_delete(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        let id = parsed["id"].as_str().ok_or("Missing id in payload")?;
        let id = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid id: {e}"))?;
        handle
            .spaces_mut()
            .group_delete(id)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn group_member_add(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        let id = parsed["id"].as_str().ok_or("Missing id in payload")?;
        let id = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid id: {e}"))?;
        let member_id = parsed["member_id"]
            .as_str()
            .ok_or("Missing member_id in payload")?;
        let member_id =
            uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member_id: {e}"))?;
        handle
            .spaces_mut()
            .group_member_add(id, member_id)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    pub async fn group_member_remove(&self, payload: &str) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let parsed: serde_json::Value =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        let id = parsed["id"].as_str().ok_or("Missing id in payload")?;
        let id = uuid::Uuid::parse_str(id).map_err(|e| format!("Invalid id: {e}"))?;
        let member_id = parsed["member_id"]
            .as_str()
            .ok_or("Missing member_id in payload")?;
        let member_id =
            uuid::Uuid::parse_str(member_id).map_err(|e| format!("Invalid member_id: {e}"))?;
        handle
            .spaces_mut()
            .group_member_remove(id, member_id)
            .map_err(|e| format!("{e}"))?;
        Ok(serde_json::json!({ "ok": true }).to_string())
    }

    /// Live-mirror tick: re-publish every entry in every outbox from
    /// the current cipher state. Idempotent; used by the daemon's
    /// post-CRUD hook and the explicit resync route.
    pub async fn outbox_resync(&self) -> Result<String, String> {
        let mut guard = self.0.inner.write().await;
        let handle = guard.as_mut().ok_or("Vault not opened".to_string())?;
        if !handle.is_unlocked() {
            return Err("Vault is locked. Unlock first.".to_string());
        }
        let results = handle
            .peers_mut()
            .outbox_resync_all()
            .map_err(|e| format!("{e}"))?;
        let json: Vec<serde_json::Value> = results
            .into_iter()
            .map(|(id, committed)| {
                serde_json::json!({ "cipher_id": id.to_string(), "committed": committed })
            })
            .collect();
        serde_json::to_string(&json).map_err(|e| format!("{e}"))
    }
}

pub(crate) fn vault_transport_coords_by_id(
    vault_id: uuid::Uuid,
) -> Option<(baluard_core::providers::Provider, String, String)> {
    let reg = baluard_core::vault::registry::VaultRegistry::load_locked().ok()?;
    for entry in reg.vaults.values() {
        if entry.vault_id != vault_id {
            continue;
        }
        let provider = match entry.provider.as_deref()? {
            "github" => baluard_core::providers::Provider::GitHub,
            "gitlab" => baluard_core::providers::Provider::GitLab,
            "codeberg" => baluard_core::providers::Provider::Codeberg,
            "bitbucket" => baluard_core::providers::Provider::Bitbucket,
            _ => return None,
        };
        let remote_url = entry.remote_url.clone()?;
        let (owner, repo) = baluard_core::providers::split_owner_repo(provider, &remote_url)?;
        return Some((provider, owner, repo));
    }
    None
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn demote_retry_resumes_pending_rotation_and_kit_reissue() {
        let dir = tempfile::tempdir().unwrap();
        let state = std::sync::Arc::new(crate::state::VaultState::new(
            dir.path().to_path_buf(),
        ));
        state
            .create_vault(r#"{"password":"test-pw","profile":"mobile_low"}"#)
            .await
            .unwrap();
        let cid = {
            let mut guard = state.inner.write().await;
            let handle = guard.as_mut().unwrap();
            handle.spaces_mut().space_prepare().unwrap();
            handle.spaces_mut().space_flip().unwrap();
            handle.spaces_mut().collection_create("Work").unwrap()
        };

        // Seed a demoted member whose role already flipped to Editor,
        // leaving a pending rotation + kit re-issue marker on disk.
        let target_id = uuid::Uuid::new_v4();
        baluard_core::vault::members::write_member(
            dir.path(),
            &baluard_core::vault::members::MemberFile {
                id: target_id,
                display_name: "ExAdmin".into(),
                email: None,
                role: baluard_core::vault::members::MemberRole::Editor,
                trust: baluard_core::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: None,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                transport_username: None,
                identity_wrap_pubkey: None,
                identity_hybrid_wrap_pubkey: None,
                extra: Default::default(),
            },
        )
        .unwrap();
        baluard_core::vault::space_meta::write_demote_rotate_pending(
            dir.path(),
            target_id,
            &[cid],
            true,
        )
        .unwrap();

        // Retrying the same non-admin role ("editor") must still resume
        // the pending collection rotation and recovery kit re-issue.
        let raw = state
            .spaces()
            .member_set_role(
                &serde_json::json!({
                    "member_id": target_id.to_string(),
                    "role": "editor",
                })
                .to_string(),
            )
            .await
            .unwrap();
        let res: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(res["changed"], false);
        assert_eq!(res["collections_rotated"], 1);
        assert!(res["new_kit_phrase"].as_str().is_some());
        assert!(
            baluard_core::vault::space_meta::read_demote_rotate_pending(dir.path(), target_id)
                .is_none(),
            "pending marker should clear after retry succeeds"
        );
    }
}
