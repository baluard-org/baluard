//! Sync domain handle: Vault Sync, Auto-Sync, P2P Sync, conflicts, and git credentials.

use zeroize::Zeroize;

use crate::state::{VaultState, mask_conflict, registry_device_id, schema_blocks_typed_merge};
use baluard_core::error::BaluardError;

/// Per-file conflict blob triples read in Phase 1: (path, base, local, remote).
type ConflictBlobSet = Vec<(String, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>)>;

/// A pending path is an entry blob only when it parses as a real UUID
/// filename; junk under ciphers/ is vault-managed, not an entry. One test
/// for the merge loop, the verdict reader and the DTO kind label so the
/// three never disagree on the same file.
pub fn is_cipher_path(path: &str) -> bool {
    path.strip_prefix("ciphers/")
        .and_then(|s| s.strip_suffix(".enc"))
        .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok())
}

/// Meta files the remote tip always wins without a decision: the activity
/// log and per-device keywraps are canonical there.
fn allowlisted_meta(path: &str) -> bool {
    path == "meta/activity.enc" || path.starts_with("meta/keywrap/")
}

#[derive(Clone, Copy)]
pub struct SyncHandle<'a>(pub(crate) &'a VaultState);

impl<'a> SyncHandle<'a> {
    /// C1: devkey seal subkey from the unlocked handle; `None` while
    /// locked. Lets the daemon's sync routes open the sealed
    /// `meta/device-privkey.json` for commit signing without exposing the
    /// handle itself.
    /// Activate autosync after a remote is attached post-unlock (the mobile
    /// git-backup path). The unlock-time activation only fires when a remote
    /// already exists, so a vault that gains its remote later — the common
    /// onboarding order: create, then wire the backup — would otherwise leave
    /// autosync inactive and every later debounced nudge would silently
    /// no-op at the !active guard, stranding local-only artifacts (pending
    /// invites, purpose writes) until the next unlock.
    pub async fn activate_autosync_after_remote(&self) {
        if self.0.autosync.is_active().await {
            return;
        }
        // One handle snapshot for everything, and only an UNLOCKED one:
        // lock() keeps the handle while zeroizing its keys, so arming on a
        // locked vault would start a seal-less coordinator that the
        // is_active early-return then keeps forever (an auto-lock racing
        // the post-unlock arm is the live window).
        let (lock_gen, device_id, devkey_seal, enroll_vk, vault_id) = {
            let guard = self.0.inner.read().await;
            let Some(handle) = guard.as_ref() else {
                return;
            };
            if !handle.is_unlocked() {
                return;
            }
            let lock_gen = self
                .0
                .autosync_lock_generation
                .load(std::sync::atomic::Ordering::SeqCst);
            (
                lock_gen,
                handle.device_id.to_string(),
                handle.devkey_seal(),
                handle.enroll_verify_key(),
                handle.vault_id,
            )
        };
        // Wire the line-ack context so the sync cycle itself re-classifies
        // the attachments line: a compaction landing mid-session is then
        // caught at the next cycle, not only at the next attach_status poll.
        self.0
            .autosync
            .set_line_ack_context(
                Some(crate::domains::devices::DevicesHandle::line_ack_path(
                    vault_id,
                )),
                crate::domains::devices::DevicesHandle::read_line_ack(vault_id),
            )
            .await;
        let has_remote = baluard_core::sync::engine::SyncEngine::new(
            &self.0.vault_path,
            &device_id,
            devkey_seal.as_deref(),
        )
        .open_repo()
        .and_then(|repo| baluard_core::sync::engine::SyncEngine::has_remote(&repo))
        .unwrap_or(false);
        if has_remote && std::env::var("BALUARD_AUTOSYNC").ok().as_deref() != Some("0") {
            self.0
                .activate_autosync_if_generation(lock_gen, device_id, devkey_seal, enroll_vk)
                .await;
        }
    }

    /// Stop the auto-sync loop without locking the vault. Host-level
    /// close/insert-replace uses this so a closed vault's background
    /// loop cannot outlive the map entry.
    pub async fn autosync_deactivate(&self) {
        self.0.autosync.deactivate().await;
    }

    /// ADR 0102: the mobile app layer turns unlock-time auto-sync on or off
    /// with the subscription entitlement. Off stops the background loop and
    /// automatic triggers while keeping manual `sync_now` wired.
    pub async fn set_autosync_allowed(&self, allowed: bool) {
        self.0
            .autosync_allowed
            .store(allowed, std::sync::atomic::Ordering::SeqCst);
        self.0.autosync.set_auto_enabled(allowed).await;
    }

    /// ADR 0130: mobile pushes sync-after-change, Wi-Fi-only, and live metered
    /// state so runtime nudges honor the same gates as the host coordinator.
    pub async fn set_nudge_policy(
        &self,
        sync_after_change: bool,
        wifi_only: bool,
        network_metered: bool,
    ) {
        self.0
            .autosync
            .set_nudge_policy(sync_after_change, wifi_only, network_metered)
            .await;
    }

    /// Phase 2b-2: decrypt the head pending conflict's base/local/remote
    /// versions, run `merge_ciphers`, and either auto-resolve (Merged) or
    /// return a masked conflict for the UI. Returns a JSON body shaped for
    /// the `sync.conflict` route.
    ///
    /// Cross-epoch safety (per design review): if any side's envelope is at
    /// an epoch this device's held SpaceGroupKey cannot reach, decryption
    /// fails cleanly. That is treated as "cannot merge" and the conflict is
    /// surfaced with a `cross_epoch: true` flag so the UI can explain it and
    /// offer keep_local/keep_remote (raw-blob, no decrypt) as the only safe
    /// verdicts. keep_both is refused for cross-epoch conflicts.
    pub async fn conflict_decrypt_and_merge(&self) -> Result<String, String> {
        use baluard_core::sync::conflict::{MergeResult, merge_ciphers};
        use baluard_core::sync::engine::SyncEngine;
        use baluard_core::types::CipherInput;
        // Phase 2b review fix #2: serialize against the sync cycle's cycle_lock
        // so two overlapping sync.conflict polls (10s + focus/visibility) can't
        // race finalize_conflicts' HEAD-tip guard. Held across the spawn_blocking
        // git reads + finalize, mirroring fire_sync / pull_only.
        let _cycle_guard = self.0.autosync.cycle_lock_guard().await;

        let pending = self
            .0
            .autosync
            .peek_pending_conflict()
            .await
            .ok_or_else(|| "no pending conflict".to_string())?;

        // BL0018: a pending set may hold several files (a long-diverged
        // sync conflicts the activity log, keywraps and ciphers together;
        // sets minted by older builds carry meta paths too). Cipher files
        // go through the field-level merge; leftover meta paths resolve to
        // the remote side, which is canonical for vault-managed files.
        let count = self.0.autosync.pending_conflict_count().await;
        // `pending` moves into the finalize closure; capture the DTO field now.
        let file_count = pending.files.len();

        let vault_path = self.0.vault_path.clone();
        let local_oid = pending.local_oid;
        let remote_oid = pending.remote_oid;
        // C1: seal subkey for the engine's signing-key load.
        let devkey_seal = {
            let g = self.0.inner.read().await;
            g.as_ref().and_then(|h| h.devkey_seal())
        };
        let device_id = {
            let g = self.0.inner.read().await;
            g.as_ref()
                .map(|h| h.device_id.to_string())
                .unwrap_or_default()
        };
        let files_for_read = pending.files.clone();
        // The finalize closure below needs these too: move clones into this
        // closure, the originals into that one.
        let vault_path_read = vault_path.clone();
        let device_id_read = device_id.clone();
        let devkey_seal_read = devkey_seal.clone();
        let per_file = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<ConflictBlobSet, String> {
                let engine = SyncEngine::new(
                    &vault_path_read,
                    &device_id_read,
                    devkey_seal_read.as_deref(),
                );
                let repo = engine.open_repo().map_err(|e| format!("open repo: {e}"))?;
                let merge_base = repo
                    .merge_base(local_oid, remote_oid)
                    .map_err(|e| format!("merge_base: {e}"))?;
                let mut out = Vec::with_capacity(files_for_read.len());
                for fp in files_for_read {
                    let base = SyncEngine::try_read_blob_from_commit(&repo, merge_base, &fp)
                        .map_err(|e| format!("read base {fp}: {e}"))?;
                    let local = SyncEngine::try_read_blob_from_commit(&repo, local_oid, &fp)
                        .map_err(|e| format!("read local {fp}: {e}"))?;
                    let remote = SyncEngine::try_read_blob_from_commit(&repo, remote_oid, &fp)
                        .map_err(|e| format!("read remote {fp}: {e}"))?;
                    out.push((fp, base, local, remote));
                }
                Ok(out)
            }),
        )
        .await
        .map_err(|_| "conflict blob read timed out".to_string())?
        .map_err(|e| format!("blob read task join: {e}"))??;

        // Phase 2 (inline): decrypt + merge + re-encrypt per cipher file.
        // Holds the vault handle borrow; these are fast CPU ops (a handful
        // of AEAD/HKDF calls).
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        let epoch = handle
            .current_epoch()
            .ok_or_else(|| "vault locked mid-merge".to_string())?;

        let mut resolved: Vec<(String, Vec<u8>)> = Vec::new();
        let mut deleted: Vec<String> = Vec::new();
        // The DTO payload: the highest-priority decision wins (entry field
        // conflicts beat delete/modify beat schema/decrypt blockers), so a
        // meta path can never mask a real entry conflict. Raw-blob verdicts
        // resolve the whole pending set from one side, so any further
        // decisions ride along with the user's pick.
        let mut decision: Option<(u8, serde_json::Value)> = None;
        // Per-file summary for the panel's advanced diff view: what is
        // incoming vs local, no git concepts.
        let mut file_summaries: Vec<serde_json::Value> = Vec::new();

        // One row per pending file for the panel's advanced view. Flags are
        // against the merge base: what THIS device changed vs what is
        // incoming from the other device, no git concepts. When all three
        // sides decrypt, "changed" means the decrypted entry differs —
        // envelope bytes alone would flag re-encryptions (rotation, merge)
        // as user edits. Vault-managed paths always follow the remote tip,
        // so they never block the decision.
        for (file_path, base_bytes, local_bytes, remote_bytes) in per_file {
            let summary_name = |json: &mut serde_json::Value, name: &str| {
                json["name"] = name.into();
            };
            let mut summary = serde_json::json!({
                "path": file_path,
                "kind": if is_cipher_path(&file_path) {
                    "entry"
                } else {
                    "vault_file"
                },
                "local_changed": local_bytes != base_bytes,
                "remote_changed": remote_bytes != base_bytes,
                // A side only "deleted" when the file existed in the base;
                // base-absent means it was added on the other side.
                "local_deleted": base_bytes.is_some() && local_bytes.is_none(),
                "remote_deleted": base_bytes.is_some() && remote_bytes.is_none(),
            });

            let mut push_summary = |s: serde_json::Value| file_summaries.push(s);

            let cipher_id = file_path
                .strip_prefix("ciphers/")
                .and_then(|s| s.strip_suffix(".enc"))
                .and_then(|s| uuid::Uuid::parse_str(s).ok());
            let Some(cipher_id) = cipher_id else {
                // Allowlisted meta (activity log, per-device keywraps) is
                // canonical on the remote tip; it never needs a decision.
                // Any other vault-managed file (members, integrity,
                // revocations, settings) is a dispute: the verdict still
                // forces these to the remote tip, but the user sees and
                // approves the replacement — a meta dispute never drains
                // silently.
                if allowlisted_meta(&file_path) {
                    match remote_bytes {
                        Some(bytes) => resolved.push((file_path, bytes)),
                        // Remote deleted it while we modified it: resolve as
                        // a deletion so write_tree sees no unmerged entry.
                        None => deleted.push(file_path),
                    }
                } else if decision.is_none() {
                    // Rank 0: any entry decision outranks the meta dispute;
                    // a meta-only set renders the dispute panel.
                    decision = Some((
                        0,
                        serde_json::json!({
                            "pending": true,
                            "reason": "meta_dispute",
                            "cross_epoch": true,
                            "unreachable_side": "meta",
                            "detail": format!("vault-managed file {file_path} changed on both sides"),
                            "count": count,
                            "file_count": file_count,
                        }),
                    ));
                }
                push_summary(summary);
                continue;
            };

            let all_some = (
                base_bytes.is_some(),
                local_bytes.is_some(),
                remote_bytes.is_some(),
            );
            if all_some != (true, true, true) {
                // Delete/modify: the surviving side's decrypted name names
                // the entry (local preferred, then remote, then base).
                let name = [&local_bytes, &remote_bytes, &base_bytes]
                    .iter()
                    .find_map(|b| {
                        b.as_ref().and_then(|bytes| {
                            handle
                                .ciphers()
                                .decrypt_cipher_bytes(cipher_id, bytes)
                                .ok()
                                .map(|c| c.name.clone())
                        })
                    });
                if let Some(n) = &name {
                    summary_name(&mut summary, n);
                }
                summary["local_changed"] = local_bytes.is_some().into();
                summary["remote_changed"] = remote_bytes.is_some().into();
                decision = match decision {
                    Some((p, j)) if p >= 3 => Some((p, j)),
                    _ => Some((
                        3,
                        serde_json::json!({
                            "pending": true,
                            "reason": "delete_modify",
                            "delete_modify": true,
                            "cross_epoch": true,
                            "name": name,
                            "count": count,
                            "file_count": file_count,
                            "cipher_id": cipher_id.to_string(),
                        }),
                    )),
                };
                push_summary(summary);
                continue;
            }
            let (Some(base_bytes), Some(local_bytes), Some(remote_bytes)) =
                (base_bytes, local_bytes, remote_bytes)
            else {
                unreachable!("guarded above");
            };

            // A side written by a newer app (item schema this build cannot
            // model) must not go through the typed merge: merge and keep_both
            // re-encrypt typed and would strip the newer fields into a merge
            // commit. Only the raw-blob verdicts are safe.
            let schema_blocked =
                [&base_bytes, &local_bytes, &remote_bytes]
                    .into_iter()
                    .any(|bytes| {
                        schema_blocks_typed_merge(
                            &handle.ciphers().stored_item_schema_bytes(cipher_id, bytes),
                        )
                    });
            if schema_blocked {
                let name = handle
                    .ciphers()
                    .decrypt_cipher_bytes(cipher_id, &local_bytes)
                    .or_else(|_| {
                        handle
                            .ciphers()
                            .decrypt_cipher_bytes(cipher_id, &remote_bytes)
                    })
                    .map(|c| c.name.clone())
                    .ok();
                if let Some(n) = &name {
                    summary_name(&mut summary, n);
                }
                decision = match decision {
                    Some((p, j)) if p >= 2 => Some((p, j)),
                    _ => Some((
                        2,
                        serde_json::json!({
                            "pending": true,
                            "reason": "newer_app",
                            "newer_schema": true,
                            // keep_both would re-encrypt typed and strip the
                            // newer fields; hide the button like cross_epoch.
                            "cross_epoch": true,
                            "name": name,
                            "count": count,
                            "file_count": file_count,
                            "cipher_id": cipher_id.to_string(),
                        }),
                    )),
                };
                push_summary(summary);
                continue;
            }

            let mut decrypted: [Option<_>; 3] = [None, None, None];
            let mut decrypt_err: Option<String> = None;
            let mut unreachable_side: Option<&str> = None;
            for (idx, bytes) in [&base_bytes, &local_bytes, &remote_bytes]
                .into_iter()
                .enumerate()
            {
                match handle.ciphers().decrypt_cipher_bytes(cipher_id, bytes) {
                    Ok(c) => decrypted[idx] = Some(c),
                    Err(e) => {
                        unreachable_side = Some(["base", "local", "remote"][idx]);
                        decrypt_err = Some(format!("{e}"));
                        break;
                    }
                }
            }
            // Name whatever side decrypted — the entry is not anonymous.
            let side_names: Vec<String> =
                decrypted.iter().flatten().map(|c| c.name.clone()).collect();
            if let Some(n) = side_names.first() {
                summary_name(&mut summary, n);
            }
            let [Some(base_cipher), Some(local_cipher), Some(remote_cipher)] = decrypted else {
                decision = match decision {
                    Some((p, j)) if p >= 1 => Some((p, j)),
                    _ => Some((
                        1,
                        serde_json::json!({
                            "pending": true,
                            "reason": "unreadable",
                            "cross_epoch": true,
                            "unreachable_side": unreachable_side,
                            "detail": decrypt_err,
                            "name": side_names.first(),
                            "count": count,
                            "file_count": file_count,
                            "cipher_id": cipher_id.to_string(),
                        }),
                    )),
                };
                push_summary(summary);
                continue;
            };

            // "Changed" on plaintext, not envelope bytes: re-encryption
            // (rotation, merge commit) alone must not read as an edit.
            let val = |c: &baluard_core::types::Cipher| serde_json::to_value(c).unwrap_or_default();
            summary["local_changed"] = (val(&local_cipher) != val(&base_cipher)).into();
            summary["remote_changed"] = (val(&remote_cipher) != val(&base_cipher)).into();
            summary_name(&mut summary, &local_cipher.name);

            let base_input = CipherInput::from_cipher(&base_cipher);
            let local_input = CipherInput::from_cipher(&local_cipher);
            let remote_input = CipherInput::from_cipher(&remote_cipher);
            match merge_ciphers(&base_input, &local_input, &remote_input) {
                MergeResult::Merged(merged) => {
                    // Re-encrypt now. Epoch = current active (design review
                    // Q1: the merging device's held epoch); seq = max+1.
                    let new_seq = local_cipher.update_seq.max(remote_cipher.update_seq) + 1;
                    let file = baluard_core::vault::cipher::encrypt_cipher(
                        handle.vault_id,
                        cipher_id,
                        &merged,
                        &handle.ciphers().derive_item_key(cipher_id, epoch),
                        epoch,
                        new_seq,
                    )
                    .map_err(|e| format!("re-encrypt merged: {e}"))?;
                    resolved.push((file_path, file.envelope_bytes));
                }
                MergeResult::Conflict(info) => {
                    let masked = mask_conflict(&local_cipher, &info);
                    decision = match decision {
                        Some((p, j)) if p >= 4 => Some((p, j)),
                        _ => Some((
                            4,
                            serde_json::json!({
                                "pending": true,
                                "reason": "field_conflict",
                                "cross_epoch": false,
                                "count": count,
                                "file_count": file_count,
                                "cipher_id": cipher_id.to_string(),
                                "name": masked.name,
                                "cipher_type": masked.cipher_type,
                                "type_changed": masked.type_changed,
                                "type_local": masked.type_local,
                                "type_remote": masked.type_remote,
                                "fields": masked.fields,
                            }),
                        )),
                    };
                }
            }
            push_summary(summary);
        }
        drop(guard);

        if let Some((_, dto)) = &mut decision {
            dto["files"] = serde_json::Value::Array(file_summaries);
            return Ok(dto.to_string());
        }

        // Phase 3 (blocking pool): write merge commit + push.
        // Distinguish push-failure (merge commit landed) from real
        // failure: a SyncError::Network on push must still drain the
        // conflict or it wedges (the finalize_conflicts HEAD guard
        // would reject all later retries against the now-advanced HEAD).
        let push_failed = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<bool, String> {
                let engine = SyncEngine::new(&vault_path, &device_id, devkey_seal.as_deref());
                let repo = engine.open_repo().map_err(|e| format!("open repo: {e}"))?;
                match engine.finalize_conflicts_with_deletions(&repo, &pending, &resolved, &deleted)
                {
                    Ok(_) => Ok(false),
                    Err(e) if baluard_core::sync::engine::is_network_error(&e) => {
                        // Merge commit landed; only the push failed.
                        // The next debounce cycle pushes it. Treat as
                        // resolved so the conflict clears.
                        Ok(true)
                    }
                    Err(e) => Err(format!("finalize merged: {e}")),
                }
            }),
        )
        .await
        .map_err(|_| "conflict finalize timed out".to_string())?
        .map_err(|e| format!("finalize task join: {e}"))??;
        self.0.autosync.note_resolved().await;
        self.0.ciphers().rebuild_cipher_index().await;
        Ok(serde_json::json!({
            "pending": self.0.autosync.pending_conflict_count().await > 0,
            "auto_merged": true,
            "push_pending": push_failed,
            "file_count": file_count,
            "files": file_summaries,
        })
        .to_string())
    }

    /// Phase 2b-3 (keep_both verdict): the local version stays at the original
    /// path (winning raw blob) AND a fresh second cipher is written under a new
    /// UUID with the remote side's decrypted content, re-encrypted under the
    /// new cipher_id + current epoch + seq 1 (mirrors `VaultHandle::add_cipher`'s
    /// new-object path per the design review). Both files go into the
    /// `finalize_conflicts` resolved vec so a single merge commit lands both.
    ///
    /// Cross-epoch: if the remote side can't be decrypted (foreign epoch),
    /// keep_both cannot run (can't clone a side we can't read) and the conflict
    /// stays pending with a cross_epoch flag for the UI.
    pub async fn conflict_resolve_keep_both(&self) -> Result<String, String> {
        use baluard_core::sync::engine::SyncEngine;
        use baluard_core::types::CipherInput;
        use baluard_core::vault::cipher::encrypt_cipher;

        // Phase 2b review fix #2: serialize against cycle_lock (same reason as
        // conflict_decrypt_and_merge).
        let _cycle_guard = self.0.autosync.cycle_lock_guard().await;

        let pending = self
            .0
            .autosync
            .peek_pending_conflict()
            .await
            .ok_or_else(|| "no pending conflict to resolve".to_string())?;
        if pending.files.len() != 1 {
            return Err("keep_both supports only single-file conflicts".to_string());
        }
        let file_path = pending.files[0].clone();
        let cipher_id = file_path
            .strip_prefix("ciphers/")
            .and_then(|s| s.strip_suffix(".enc"))
            .ok_or_else(|| format!("unexpected conflict path shape: {file_path}"))?
            .parse::<uuid::Uuid>()
            .map_err(|e| format!("cipher_id parse from {file_path}: {e}"))?;

        // device_id for the SyncEngine commit-author context (2b-2 review fix).
        let device_id_str = {
            let guard = self.0.inner.read().await;
            guard
                .as_ref()
                .ok_or("Vault not opened".to_string())?
                .device_id
                .to_string()
        };

        // Phase 1 (blocking): read both sides' raw blobs.
        type ConflictBlobPair = (Option<Vec<u8>>, Option<Vec<u8>>);
        let vault_path = self.0.vault_path.clone();
        let local_oid = pending.local_oid;
        let remote_oid = pending.remote_oid;
        let fp_for_read = file_path.clone();
        // C1: seal subkey for the engine's signing-key load.
        let devkey_seal = {
            let g = self.0.inner.read().await;
            g.as_ref().and_then(|h| h.devkey_seal())
        };
        let device_id = {
            let g = self.0.inner.read().await;
            g.as_ref()
                .map(|h| h.device_id.to_string())
                .unwrap_or_default()
        };
        let (local_bytes, remote_bytes) = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<ConflictBlobPair, String> {
                let engine = SyncEngine::new(&vault_path, &device_id, devkey_seal.as_deref());
                let repo = engine.open_repo().map_err(|e| format!("open repo: {e}"))?;
                let local = SyncEngine::try_read_blob_from_commit(&repo, local_oid, &fp_for_read)
                    .map_err(|e| format!("read local: {e}"))?;
                let remote = SyncEngine::try_read_blob_from_commit(&repo, remote_oid, &fp_for_read)
                    .map_err(|e| format!("read remote: {e}"))?;
                Ok((local, remote))
            }),
        )
        .await
        .map_err(|_| "conflict blob read timed out".to_string())?
        .map_err(|e| format!("blob read task join: {e}"))??;
        let (Some(local_bytes), Some(remote_bytes)) = (local_bytes, remote_bytes) else {
            return Err(
                "keep_both is unavailable when one side deleted the entry; use keep local or keep remote"
                    .to_string(),
            );
        };

        // Phase 2 (inline): decrypt remote, re-encrypt under a new UUID.
        let guard = self.0.inner.read().await;
        let handle = guard.as_ref().ok_or("Vault not opened".to_string())?;
        // keep_both clones the remote side typed: refuse when this build
        // cannot model it, or the clone silently drops the newer fields.
        // Only the raw-blob verdicts apply (same restriction as the merge
        // gate's newer_schema response).
        for bytes in [&local_bytes, &remote_bytes] {
            if schema_blocks_typed_merge(
                &handle.ciphers().stored_item_schema_bytes(cipher_id, bytes),
            ) {
                return Err(
                    "keep_both is unavailable for entries written by a newer app version; use keep local or keep remote"
                        .to_string(),
                );
            }
        }
        let remote_cipher = match handle
            .ciphers()
            .decrypt_cipher_bytes(cipher_id, &remote_bytes)
        {
            Ok(c) => c,
            Err(e) => {
                drop(guard);
                // Only a genuine epoch mismatch is cross_epoch; damaged
                // bytes should not masquerade as one in the UI.
                let cross = matches!(
                    e,
                    baluard_core::error::BaluardError::Vault(
                        baluard_core::error::VaultError::CrossEpoch { .. }
                    )
                );
                return Ok(serde_json::json!({
                    "pending": true,
                    "cross_epoch": cross,
                    "unreachable_side": "remote",
                    "detail": format!("{e}"),
                    "error": "keep_both needs to decrypt the remote side, which is at an unreachable epoch",
                })
                .to_string());
            }
        };
        let new_id = uuid::Uuid::new_v4();
        let epoch = handle.current_epoch().ok_or("vault locked mid-keep-both")?;
        let mut remote_input = CipherInput::from_cipher(&remote_cipher);
        // The clone is a fresh cipher id: attachment files stay bound to
        // the original (their AAD names the old cipher), so copying the
        // metadata alone would list undecryptable entries. The user
        // re-attaches on the clone.
        remote_input.attachments = Vec::new();
        let new_file = encrypt_cipher(
            handle.vault_id,
            new_id,
            &remote_input,
            &handle.ciphers().derive_item_key(new_id, epoch),
            epoch,
            1, // new cipher: seq starts at 1, mirrors add_cipher
        )
        .map_err(|e| format!("re-encrypt clone: {e}"))?;
        let new_path = format!("ciphers/{new_id}.enc");
        // resolved = [original path with LOCAL bytes, new path with CLONE bytes]
        let resolved = vec![
            (file_path.clone(), local_bytes),
            (new_path, new_file.envelope_bytes),
        ];
        drop(guard);

        // Phase 3 (blocking): finalize (single merge commit lands both files).
        // Distinguish push-failure (merge landed) from real failure so the
        // conflict doesn't wedge against finalize_conflicts' HEAD guard.
        let vault_path = self.0.vault_path.clone();
        let pending_for_finalize = pending.clone();
        // C1: seal subkey for the finalize commit's signing key.
        let devkey_seal = {
            let g = self.0.inner.read().await;
            g.as_ref().and_then(|h| h.devkey_seal())
        };
        let push_failed = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || -> Result<bool, String> {
                let engine = SyncEngine::new(&vault_path, &device_id_str, devkey_seal.as_deref());
                let repo = engine.open_repo().map_err(|e| format!("open repo: {e}"))?;
                match engine.finalize_conflicts(&repo, &pending_for_finalize, &resolved) {
                    Ok(_) => Ok(false),
                    Err(e) if baluard_core::sync::engine::is_network_error(&e) => Ok(true),
                    Err(e) => Err(format!("finalize keep_both: {e}")),
                }
            }),
        )
        .await
        .map_err(|_| "conflict finalize timed out".to_string())?
        .map_err(|e| format!("finalize task join: {e}"))??;
        self.0.autosync.note_resolved().await;
        // The clone is a brand-new cipher_id the index has never seen; rebuild
        // so vault.list surfaces it immediately.
        self.0.ciphers().rebuild_cipher_index().await;
        Ok(serde_json::json!({
            "resolved": true,
            "remaining": self.0.autosync.pending_conflict_count().await,
            "new_cipher_id": new_id.to_string(),
            "push_pending": push_failed,
        })
        .to_string())
    }

    /// Phase 2b-1 (keep_local / keep_remote verdicts): read the raw blob from
    /// the chosen side's OID and hand the bytes to `finalize_conflicts` —
    /// no decryption happens on this path (cross-epoch safe by construction).
    /// `keep_both` delegates to [`VaultState::conflict_resolve_keep_both`].
    ///
    /// Single implementation shared by the daemon's `sync.conflict.resolve`
    /// route and the mobile FFI (one implementation, two hosts, zero drift).
    pub async fn conflict_resolve_verdict(&self, verdict: &str) -> Result<String, String> {
        use baluard_core::sync::engine::SyncEngine;

        if verdict == "keep_both" {
            return self.conflict_resolve_keep_both().await;
        }

        // Serialize against cycle_lock: two overlapping resolve calls could
        // race finalize_conflicts' HEAD-tip guard (2b review fix #2).
        let _cycle_guard = self.0.autosync.cycle_lock_guard().await;

        let pending = self
            .0
            .autosync
            .peek_pending_conflict()
            .await
            .ok_or_else(|| "no pending conflict to resolve".to_string())?;

        let src_oid = match verdict {
            "keep_local" => pending.local_oid,
            "keep_remote" => pending.remote_oid,
            other => return Err(format!("unknown verdict: {other}")),
        };

        let vault_path = self.0.vault_path.clone();
        let device = registry_device_id(&vault_path);
        let pending_clone = pending.clone();
        // C1: seal subkey for the finalize commit's signing key.
        let devkey_seal = {
            let g = self.0.inner.read().await;
            g.as_ref().and_then(|h| h.devkey_seal())
        };
        let join_result = tokio::time::timeout(
            crate::autosync::SYNC_OP_TIMEOUT,
            tokio::task::spawn_blocking(move || -> (bool, Option<String>) {
                let engine = SyncEngine::new(&vault_path, &device, devkey_seal.as_deref());
                let repo = match engine.open_repo() {
                    Ok(r) => r,
                    Err(e) => return (false, Some(format!("open repo: {e}"))),
                };
                // Read each conflicting file's bytes from the chosen side; absent
                // paths in a delete/modify conflict resolve as deletions.
                // Non-cipher vault-managed paths always read from the REMOTE
                // tip regardless of the verdict: keep_local on a rotated
                // epoch/integrity file would push stale-epoch meta into a
                // rotated vault (the panel's keep_local only speaks ciphers).
                let mut resolved: Vec<(String, Vec<u8>)> =
                    Vec::with_capacity(pending_clone.files.len());
                let mut deleted: Vec<String> = Vec::new();
                for f in &pending_clone.files {
                    let read_oid = if is_cipher_path(f) {
                        src_oid
                    } else {
                        pending_clone.remote_oid
                    };
                    match SyncEngine::try_read_blob_from_commit(&repo, read_oid, f) {
                        Ok(Some(bytes)) => resolved.push((f.clone(), bytes)),
                        Ok(None) => deleted.push(f.clone()),
                        Err(e) => return (false, Some(format!("read {f}: {e}"))),
                    }
                }
                match engine.finalize_conflicts_with_deletions(
                    &repo,
                    &pending_clone,
                    &resolved,
                    &deleted,
                ) {
                    Ok(_) => (true, None),
                    // Push network failure still leaves the merge commit
                    // written locally; treat as success for queue-draining
                    // (the coordinator retries the push on the next cycle).
                    Err(e) if baluard_core::sync::engine::is_network_error(&e) => (true, None),
                    Err(e) => (false, Some(format!("finalize: {e}"))),
                }
            }),
        )
        .await;
        let (merge_ok, err) = match join_result {
            Ok(Ok(inner)) => inner,
            Ok(Err(join_e)) => (false, Some(format!("finalize task join: {join_e}"))),
            Err(_) => (false, Some("conflict finalize timed out".to_string())),
        };
        if !merge_ok {
            return Err(err.unwrap_or_else(|| "finalize failed".to_string()));
        }

        // Drain the head. note_resolved transitions to Dirty (re-sync) when
        // the queue empties.
        self.0.autosync.note_resolved().await;
        // The resolution wrote cipher files via SyncEngine, bypassing
        // VaultHandle's index-rebuild hooks. Rebuild (best-effort).
        self.0.ciphers().rebuild_cipher_index().await;

        Ok(serde_json::json!({
            "resolved": true,
            "remaining": self.0.autosync.pending_conflict_count().await,
        })
        .to_string())
    }

    /// Store or update the custom-remote credentials (device-local files).
    /// Token-gated but NOT a cover mutation: the artifacts are gitignored
    /// device-local state with nothing to sync.
    pub async fn git_credentials_set(&self, payload: &str) -> Result<String, String> {
        use base64::Engine as _;
        #[derive(serde::Deserialize)]
        struct Payload {
            host: String,
            #[serde(default)]
            token: Option<zeroize::Zeroizing<String>>,
            #[serde(default)]
            username: Option<String>,
            #[serde(default)]
            ssh_passphrase: Option<zeroize::Zeroizing<String>>,
            #[serde(default)]
            ssh_key_b64: Option<zeroize::Zeroizing<String>>,
        }
        let p: Payload =
            serde_json::from_str(payload).map_err(|e| format!("Invalid payload: {e}"))?;
        if p.host.trim().is_empty() {
            return Err("custom remote host is required".into());
        }
        let ssh_pem = match p.ssh_key_b64.as_deref().map(|s| s.as_str()) {
            None | Some("") => None,
            Some(b64) => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64.trim())
                    .map_err(|_| "ssh_key_b64 is not valid base64".to_string())?;
                Some(zeroize::Zeroizing::new(String::from_utf8(bytes).map_err(
                    |e| {
                        let mut raw = e.into_bytes();
                        zeroize::Zeroize::zeroize(&mut raw);
                        "SSH key material is not valid UTF-8".to_string()
                    },
                )?))
            }
        };
        let mut update = baluard_core::sync::credentials::CustomCredentialsUpdate {
            token: p.token.map(|z| z.as_str().to_string()),
            username: p.username,
            ssh_passphrase: p.ssh_passphrase.map(|z| z.as_str().to_string()),
            ssh_key_pem: ssh_pem.map(|z| z.as_str().to_string()),
        };
        let applied = baluard_core::sync::credentials::apply_custom_credentials(
            &self.0.vault_path,
            &p.host,
            &update,
        );
        // The update struct holds plaintext secrets with no zeroize on
        // drop; wipe before the result propagates so the error path is
        // covered too.
        update.token.zeroize();
        update.ssh_passphrase.zeroize();
        update.ssh_key_pem.zeroize();
        applied?;
        Ok(r#"{"stored": true}"#.to_string())
    }

    /// The remote URL of the vault's origin, for the UI's test-connection
    /// and credential flows.
    pub async fn git_remote_url(&self) -> Result<String, String> {
        let path = self.0.vault_path.clone();
        tokio::task::spawn_blocking(move || {
            let repo =
                git2::Repository::open(&path).map_err(|e| format!("git open failed: {e}"))?;
            repo.find_remote("origin")
                .map_err(|e| format!("no origin remote: {e}"))?
                .url()
                .map(|s| s.to_string())
                .map_err(|_| "origin has no URL".to_string())
        })
        .await
        .map_err(|e| format!("join error: {e}"))?
    }

    /// Classify the shared message board for this device. Works on a
    /// locked vault — the classification needs no keys, only the
    /// repository.
    async fn snapshot_sync_auth(&self) -> (bool, crate::sync::SyncAuth) {
        let g = self.0.inner.read().await;
        match g.as_ref() {
            Some(h) => (true, crate::sync::SyncAuth::from_handle(h)),
            None => (false, crate::sync::SyncAuth::default()),
        }
    }

    async fn run_blocking_sync<F, T>(&self, op: F) -> Result<T, BaluardError>
    where
        F: FnOnce(std::path::PathBuf, crate::sync::SyncAuth) -> Result<T, BaluardError>
            + Send
            + 'static,
        T: Send + 'static,
    {
        let vault_path = self.0.vault_path.clone();
        let joined = tokio::time::timeout(crate::autosync::SYNC_OP_TIMEOUT, async {
            // Acquire cycle_lock before snapshotting sync auth so a waiting
            // operation never signs with a seal invalidated by an earlier cycle.
            let cycle_guard = self.0.autosync.cycle_lock_owned().await;
            let (_, auth) = self.snapshot_sync_auth().await;
            // Move cycle_lock into spawn_blocking so a timeout never releases the
            // lock while git2 is still mutating the repo on the blocking thread.
            tokio::task::spawn_blocking(move || {
                let _cycle_guard = cycle_guard;
                op(vault_path, auth)
            })
            .await
        })
        .await;
        match joined {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => Err(BaluardError::Sync(baluard_core::error::SyncError::Network(
                format!("Task join: {e}"),
            ))),
            Err(_) => Err(BaluardError::Sync(baluard_core::error::SyncError::TimedOut)),
        }
    }

    /// Refresh the peer roster and the supervisor material from the
    /// encrypted map (revoke, status reads, foreground resume). No-op
    /// without the p2p feature.
    pub async fn refresh_p2p_roster(&self) {
        #[cfg(feature = "p2p")]
        {
            let Some(meta_ikm) = self.unlocked_meta_ikm().await else {
                return;
            };
            let (unlocked, auth) = self.snapshot_sync_auth().await;
            let device_id = auth
                .device_id
                .unwrap_or_else(|| crate::bridge_policy::first_device_id(&self.0.vault_path));
            match crate::p2p::decrypt_p2p_node_ids(&meta_ikm, &self.0.vault_path) {
                Ok(map) => {
                    let ids = crate::p2p::peer_node_ids_from_map(&map, &device_id);
                    self.0.p2p.update_peer_node_ids(ids).await;
                    // Refresh the supervisor's material so a rotation
                    // during this session heals on the next dial pass
                    // (review B1).
                    if unlocked {
                        self.0
                            .p2p
                            .set_material(Some(crate::p2p::P2pMaterial {
                                meta_ikm,
                                devkey_seal: self.devkey_seal_for_p2p().await,
                                device_id,
                            }))
                            .await;
                    }
                }
                // Undecryptable after a rotation: fail closed until the
                // material refreshes.
                Err(_) => self.0.p2p.update_peer_node_ids(std::iter::empty()).await,
            }
        }
    }

    /// Current devkey seal for the supervisor context (fresh per refresh).
    #[cfg(feature = "p2p")]
    async fn devkey_seal_for_p2p(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        let g = self.0.inner.read().await;
        g.as_ref().and_then(|h| h.devkey_seal())
    }

    /// Captured meta IKM for the settings-decryption helpers; None while
    /// locked (the map is root-domain, the devkey seal is not enough).
    #[cfg(feature = "p2p")]
    async fn unlocked_meta_ikm(&self) -> Option<zeroize::Zeroizing<[u8; 64]>> {
        let g = self.0.inner.read().await;
        let handle = g.as_ref()?;
        if !handle.is_unlocked() {
            return None;
        }
        Some(handle.unlocked().meta_ikm())
    }

    pub async fn sync_init(&self) -> Result<crate::sync::InitOutcome, BaluardError> {
        self.run_blocking_sync(|vp, auth| crate::sync::init(&vp, &auth))
            .await
    }

    pub async fn sync_remote(&self, url: &str) -> Result<crate::sync::RemoteOutcome, BaluardError> {
        let url_owned = url.to_string();
        self.run_blocking_sync(move |vp, _| crate::sync::set_remote(&vp, &url_owned))
            .await
    }

    pub async fn sync_has_remote(&self) -> Result<bool, BaluardError> {
        let vp = self.0.vault_path.clone();
        tokio::task::spawn_blocking(move || crate::sync::has_remote(&vp))
            .await
            .map_err(|e| {
                BaluardError::Sync(baluard_core::error::SyncError::Network(format!(
                    "Task join: {e}"
                )))
            })?
    }

    pub async fn sync_push(&self) -> Result<crate::sync::PushOutcome, BaluardError> {
        if let Err(e) = self.0.autosync.ensure_line_synced().await {
            return Err(BaluardError::Sync(
                baluard_core::error::SyncError::StateMachine(e),
            ));
        }
        if self.0.autosync.is_paused().await {
            return Err(BaluardError::Sync(baluard_core::error::SyncError::Paused));
        }
        let out = self
            .run_blocking_sync(|vp, auth| crate::sync::push(&vp, &auth))
            .await?;
        crate::autosync::stamp_last_synced(&self.0.vault_path);
        let _ = self.0.audit_reporter.flush_now().await;
        Ok(out)
    }

    pub async fn sync_pull(&self) -> Result<crate::sync::PullOutcome, BaluardError> {
        if self.0.autosync.is_paused().await {
            return Err(BaluardError::Sync(baluard_core::error::SyncError::Paused));
        }
        let out = self
            .run_blocking_sync(|vp, auth| crate::sync::pull(&vp, &auth))
            .await?;
        crate::autosync::stamp_last_synced(&self.0.vault_path);
        self.refresh_p2p_roster().await;
        let _ = self.0.audit_reporter.flush_now().await;
        Ok(out)
    }

    pub async fn sync_revoke(
        &self,
        commit: &str,
        reason: &str,
    ) -> Result<crate::sync::RevokeOutcome, BaluardError> {
        let commit_owned = commit.to_string();
        let reason_owned = reason.to_string();
        self.run_blocking_sync(move |vp, auth| {
            crate::sync::revoke(&vp, &auth, &commit_owned, &reason_owned)
        })
        .await
    }

    pub async fn sync_status(&self) -> Result<crate::sync::SyncStatus, BaluardError> {
        let vp = self.0.vault_path.clone();
        let mut st = tokio::task::spawn_blocking(move || crate::sync::status(&vp))
            .await
            .map_err(|e| {
                BaluardError::Sync(baluard_core::error::SyncError::Network(format!(
                    "Task join: {e}"
                )))
            })??;
        let mem_last = self.0.autosync.last_sync_secs().await;
        st.last_synced = match (st.last_synced, mem_last) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        Ok(st)
    }

    pub async fn sync_log(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::sync::CommitSummary>, BaluardError> {
        let vp = self.0.vault_path.clone();
        tokio::task::spawn_blocking(move || crate::sync::log(&vp, limit))
            .await
            .map_err(|e| {
                BaluardError::Sync(baluard_core::error::SyncError::Network(format!(
                    "Task join: {e}"
                )))
            })?
    }

    pub async fn join_poll(&self) -> Result<crate::sync::JoinPollOutcome, BaluardError> {
        let (introduced, approved) = baluard_core::vault::members::join_status(&self.0.vault_path);
        if introduced && !approved && !self.0.is_unlocked().await {
            let vp = self.0.vault_path.clone();
            return tokio::task::spawn_blocking(move || crate::sync::join_poll(&vp))
                .await
                .map_err(|e| {
                    BaluardError::Sync(baluard_core::error::SyncError::Network(format!(
                        "Task join: {e}"
                    )))
                });
        }
        Ok(crate::sync::JoinPollOutcome {
            introduced,
            approved,
        })
    }

    pub async fn sync_now(&self) -> Result<crate::autosync::PullReport, BaluardError> {
        if !self.0.is_unlocked().await {
            return Err(BaluardError::Vault(baluard_core::error::VaultError::Locked));
        }
        let device_id = self.0.device_id().await;
        let (report, detail) = self.0.autosync.sync_now_detailed(device_id).await;
        if report == crate::autosync::PullReport::Error {
            return Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
                detail.unwrap_or_else(|| "sync failed".to_string()),
            )));
        }
        self.refresh_p2p_roster().await;
        let _ = self.0.audit_reporter.flush_now().await;
        Ok(report)
    }

    pub async fn sync_pull_now(&self) -> Result<crate::autosync::PullReport, BaluardError> {
        let device_id = self.0.device_id().await;
        let (report, detail) = self.0.autosync.pull_now_detailed(device_id).await;
        if report == crate::autosync::PullReport::Error {
            return Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
                detail.unwrap_or_else(|| "pull failed".to_string()),
            )));
        }
        self.refresh_p2p_roster().await;
        let _ = self.0.audit_reporter.flush_now().await;
        Ok(report)
    }

    pub async fn sync_autosync_status(&self) -> crate::autosync::AutoSyncStatus {
        self.0.autosync.status().await
    }

    pub async fn p2p_status(&self) -> crate::p2p::P2pStatus {
        #[cfg(feature = "p2p")]
        {
            // Every status read is a chance to heal a rotation-stale
            // supervisor (review N3): refresh roster + material while the
            // session can still decrypt settings.enc.
            self.refresh_p2p_roster().await;
            self.0.p2p.status().await
        }
        #[cfg(not(feature = "p2p"))]
        {
            crate::p2p::P2pStatus {
                enabled: false,
                running: false,
                node_id: None,
            }
        }
    }

    pub async fn p2p_enable(&self) -> Result<crate::p2p::P2pStatus, BaluardError> {
        #[cfg(feature = "p2p")]
        {
            let (unlocked, auth) = self.snapshot_sync_auth().await;
            if !unlocked {
                return Err(BaluardError::Vault(baluard_core::error::VaultError::Locked));
            }
            let device_id = auth
                .device_id
                .clone()
                .unwrap_or_else(|| crate::bridge_policy::first_device_id(&self.0.vault_path));
            // Enable publishes settings.enc, which the commit policy
            // reserves for owners/admins; an Editor would commit a file
            // every peer refuses.
            if !device_can_publish_settings(&self.0.vault_path, &device_id) {
                return Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
                    "P2P sync requires an owner or admin role on this vault".into(),
                )));
            }
            // Pull first so peer NodeId entries and roster deltas are
            // current before the roster is built (p2p-nodeid-discovery
            // decision 3). Best-effort: a first-ever enable may have no
            // remote yet.
            let _ = self.0.autosync.pull_now_detailed(device_id.clone()).await;
            let node_id = match self.p2p_start_core(&auth).await {
                Ok(id) => id,
                Err(e) => {
                    self.0.p2p.set_material(None).await;
                    return Err(e);
                }
            };
            // start() no longer arms the flag (a disable racing a resume
            // must win), so enable owns it explicitly.
            self.0.p2p.set_enabled(true);
            // Publish this device's NodeId into the encrypted map. The
            // nudge carries settings.enc through the signed-commit path;
            // peers learn the new NodeId on their next pull.
            {
                let g = self.0.inner.read().await;
                if let Some(handle) = g.as_ref() {
                    handle
                        .store_p2p_node_id(&device_id, &node_id)
                        .map_err(|e| {
                            BaluardError::Sync(baluard_core::error::SyncError::Git(format!(
                                "p2p publish: {e}"
                            )))
                        })?;
                }
            }
            // Persist the armed flag so a process kill (mobile) resumes
            // the endpoint at the next unlock (ADR 0123 startup dial).
            {
                let g = self.0.inner.read().await;
                if let Some(handle) = g.as_ref() {
                    handle.set_p2p_enabled(&device_id, true).map_err(|e| {
                        BaluardError::Sync(baluard_core::error::SyncError::Git(format!(
                            "p2p persist: {e}"
                        )))
                    })?;
                }
            }
            self.0.autosync.nudge(device_id).await;
            Ok(self.0.p2p.status().await)
        }
        #[cfg(not(feature = "p2p"))]
        Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
            "P2P sync is not enabled in this build".into(),
        )))
    }

    /// Restart the endpoint after the mobile-background or vault-lock stop.
    /// Quiet no-op when the feature is disabled (explicit disable cleared
    /// the flag) or the vault is locked; the next unlock re-arms it.
    pub async fn p2p_resume(&self) -> Result<crate::p2p::P2pStatus, BaluardError> {
        #[cfg(feature = "p2p")]
        {
            // Source of truth is the persisted flag: it survives process
            // restarts, so unlock resumes a phone-killed endpoint (ADR 0123
            // startup dial). A lock racing the start below bumps the
            // generation and the re-check tears the endpoint back down.
            let generation = self
                .0
                .autosync_lock_generation
                .load(std::sync::atomic::Ordering::SeqCst);
            let persisted = {
                let g = self.0.inner.read().await;
                match g.as_ref() {
                    Some(handle) => {
                        let device_id = handle.device_id.to_string();
                        handle.stored_p2p_enabled(&device_id)?
                    }
                    None => false,
                }
            };
            if !persisted || self.0.p2p.status().await.running {
                return Ok(self.0.p2p.status().await);
            }
            // The in-memory flag starts false on a fresh process; resume
            // owns it from here, exactly like enable (review N1: without
            // this, the post-start race check tears the freshly restarted
            // endpoint right back down).
            self.0.p2p.set_enabled(true);
            let (unlocked, auth) = self.snapshot_sync_auth().await;
            if !unlocked {
                self.0.p2p.set_enabled(false);
                self.0.p2p.stop().await;
                return Ok(self.0.p2p.status().await);
            }
            if let Err(e) = self.p2p_start_core(&auth).await {
                self.0.p2p.set_material(None).await;
                self.0.p2p.set_enabled(false);
                return Err(e);
            }
            let still_unlocked = self
                .0
                .autosync_lock_generation
                .load(std::sync::atomic::Ordering::SeqCst)
                == generation;
            // Re-read the flag: a disable that raced the start clears it.
            let persisted_now = {
                let g = self.0.inner.read().await;
                match g.as_ref() {
                    Some(handle) => {
                        let device_id = handle.device_id.to_string();
                        handle.stored_p2p_enabled(&device_id)?
                    }
                    None => false,
                }
            };
            if !still_unlocked || !persisted_now {
                self.0.p2p.stop().await;
                self.0.p2p.set_enabled(false);
            }
            Ok(self.0.p2p.status().await)
        }
        #[cfg(not(feature = "p2p"))]
        Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
            "P2P sync is not enabled in this build".into(),
        )))
    }

    /// Shared enable/resume path: derive the per-vault node seed, rebuild
    /// the roster from the encrypted map, and start the endpoint.
    #[cfg(feature = "p2p")]
    async fn p2p_start_core(&self, auth: &crate::sync::SyncAuth) -> Result<String, BaluardError> {
        let device_id = auth
            .device_id
            .clone()
            .unwrap_or_else(|| crate::bridge_policy::first_device_id(&self.0.vault_path));
        let vault_id = self
            .0
            .vault_id_str()
            .await
            .map_err(|e| BaluardError::Vault(baluard_core::error::VaultError::Metadata(e)))?;
        // settings.enc is root-domain: capture the meta IKM so the
        // supervisor can re-read the peer map without vault state.
        let Some(meta_ikm) = self.unlocked_meta_ikm().await else {
            return Err(BaluardError::Vault(baluard_core::error::VaultError::Locked));
        };
        let signing_seed = crate::sync::device_signing_seed(&self.0.vault_path, auth)?;
        let node_seed = crate::p2p::P2pManager::derive_node_seed(&signing_seed, &vault_id)
            .map_err(|e| BaluardError::Vault(baluard_core::error::VaultError::Metadata(e)))?;
        let current_map =
            crate::p2p::decrypt_p2p_node_ids(&meta_ikm, &self.0.vault_path).unwrap_or_default();
        let peers = crate::p2p::peer_node_ids_from_map(&current_map, &device_id);
        // Arm the supervisor's material via the start parameter so the
        // first dial pass sees current sync-side state; the domain
        // refreshes it whenever it reads the map fresh.
        let ctx = crate::p2p::SupervisorContext {
            vault_path: self.0.vault_path.clone(),
            cycle_success: self.0.autosync.subscribe_cycle_success(),
            paused: self.0.autosync.paused_flag(),
        };
        self.0
            .p2p
            .start(
                &node_seed,
                self.0.vault_path.clone(),
                &peers,
                Some(ctx),
                Some(crate::p2p::P2pMaterial {
                    meta_ikm,
                    devkey_seal: auth.devkey_seal.clone(),
                    device_id,
                }),
            )
            .await
            .map_err(|e| BaluardError::Sync(baluard_core::error::SyncError::Git(e)))
    }

    pub async fn p2p_disable(&self) -> crate::p2p::P2pStatus {
        #[cfg(feature = "p2p")]
        {
            // Persist the cleared flag BEFORE the teardown (review risk 1:
            // a resume landing mid-disable re-reads it and must find it
            // already false).
            {
                let g = self.0.inner.read().await;
                if let Some(handle) = g.as_ref() {
                    let device_id = handle.device_id.to_string();
                    let _ = handle.set_p2p_enabled(&device_id, false);
                }
            }
            self.0.p2p.set_enabled(false);
            // Disarm the supervisor material before the teardown so no
            // in-flight dial pass can race the stop.
            self.0.p2p.set_material(None).await;
            self.0.p2p.stop().await;
            self.0.p2p.status().await
        }
        #[cfg(not(feature = "p2p"))]
        self.p2p_status().await
    }

    pub async fn p2p_sync(
        &self,
        peer_node_id: &str,
    ) -> Result<crate::p2p::P2pSyncOutcome, BaluardError> {
        #[cfg(feature = "p2p")]
        {
            let (unlocked, auth) = self.snapshot_sync_auth().await;
            if !unlocked {
                return Err(BaluardError::Vault(baluard_core::error::VaultError::Locked));
            }
            if self.0.autosync.is_paused().await {
                return Err(BaluardError::Sync(baluard_core::error::SyncError::Paused));
            }
            let peer: iroh::NodeId = peer_node_id.trim().parse().map_err(|e| {
                BaluardError::Sync(baluard_core::error::SyncError::Network(format!(
                    "Invalid peer NodeId: {e}"
                )))
            })?;
            let _cycle = self.0.autosync.cycle_lock_guard().await;
            let device_id = auth
                .device_id
                .unwrap_or_else(|| crate::bridge_policy::first_device_id(&self.0.vault_path));
            // A peer missing from the encrypted map is not enrolled and
            // must be refused: refresh the roster from the map first.
            if let Some(meta_ikm) = self.unlocked_meta_ikm().await
                && let Ok(map) = crate::p2p::decrypt_p2p_node_ids(&meta_ikm, &self.0.vault_path)
            {
                let ids = crate::p2p::peer_node_ids_from_map(&map, &device_id);
                self.0.p2p.update_peer_node_ids(ids).await;
            }
            let outcome = self
                .0
                .p2p
                .sync_peer(
                    peer,
                    "main",
                    &self.0.vault_path,
                    &device_id,
                    auth.devkey_seal.as_ref(),
                )
                .await
                .map_err(|e| BaluardError::Sync(baluard_core::error::SyncError::Git(e)))?;
            // Post-transfer refresh: the fetched commits may carry a
            // peer's freshly published NodeId.
            if let Some(meta_ikm) = self.unlocked_meta_ikm().await
                && let Ok(map) = crate::p2p::decrypt_p2p_node_ids(&meta_ikm, &self.0.vault_path)
            {
                let ids = crate::p2p::peer_node_ids_from_map(&map, &device_id);
                self.0.p2p.update_peer_node_ids(ids).await;
            }
            crate::autosync::stamp_last_synced(&self.0.vault_path);
            Ok(outcome)
        }
        #[cfg(not(feature = "p2p"))]
        {
            let _ = peer_node_id;
            Err(BaluardError::Sync(baluard_core::error::SyncError::Git(
                "P2P sync is not enabled in this build".into(),
            )))
        }
    }
}

/// Whether this device may publish settings.enc (P2P enable does).
/// Legacy personal vaults have no members subtree and stay
/// admin-equivalent; in strict vaults an unbound device is a pending
/// joiner and must not enable P2P.
#[cfg(feature = "p2p")]
fn device_can_publish_settings(vault_path: &std::path::Path, device_id: &str) -> bool {
    use baluard_core::vault::members::{list_device_bindings, list_members};
    let Ok(members) = list_members(vault_path) else {
        return false;
    };
    if members.is_empty() {
        return true;
    }
    let Ok(device_uuid) = uuid::Uuid::parse_str(device_id) else {
        return false;
    };
    for member in members {
        for binding in list_device_bindings(vault_path, member.id) {
            if binding.device_id == device_uuid {
                return matches!(
                    member.role,
                    baluard_core::vault::members::MemberRole::Owner
                        | baluard_core::vault::members::MemberRole::Admin
                );
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::state::VaultState;

    #[cfg(feature = "git-sync")]
    #[tokio::test]
    async fn sync_revoke_is_not_blocked_when_autosync_is_paused() {
        let dir = tempfile::tempdir().unwrap();
        let state = VaultState::new(dir.path().to_path_buf());
        state
            .create_vault(r#"{"password":"TestPass123!","profile":"mobile_low"}"#)
            .await
            .unwrap();

        // Even if autosync is paused (NeedsDecision), sync_revoke must not
        // return SyncError::Paused because device revocation is a security action.
        let err = state
            .sync()
            .sync_revoke("deadbeef", "compromised")
            .await
            .unwrap_err();
        assert!(
            !matches!(
                err,
                baluard_core::error::BaluardError::Sync(baluard_core::error::SyncError::Paused)
            ),
            "sync_revoke must not be blocked by Paused: {err:?}"
        );
    }
}
