//! Vault ciphers domain facade: cipher CRUD, search/index, folders, tags,
//! attachments, and generator history.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::cipher;
use super::handle::{UnlockedState, VaultHandle, VaultState};
use super::index;
use crate::crypto::hkdf_derive;
use crate::error::{BaluardError, VaultError};
use crate::keys::hierarchy::{ItemKey, RootKey};
use crate::types::{Cipher, CipherInput, Tier};

/// Collect a folder ID and all its descendant folder IDs.
fn collect_descendant_ids(
    folder_id: Uuid,
    folders: &[crate::vault::manifest::Folder],
) -> HashSet<Uuid> {
    let mut result = HashSet::new();
    result.insert(folder_id);
    let mut queue = vec![folder_id];
    // Synced or corrupt data can carry a parent cycle; skipping the
    // ids already visited is what keeps this walk finite.
    while let Some(current) = queue.pop() {
        for f in folders {
            if f.parent_id == Some(current) && result.insert(f.id) {
                queue.push(f.id);
            }
        }
    }
    result
}

/// Header-only crash-convergence probe: the surviving copy of a
/// dual-domain id is the one with the greater update_seq.
fn envelope_update_seq(path: &std::path::Path) -> Option<u64> {
    let bytes = std::fs::read(path).ok()?;
    crate::vault::envelope::deserialize(&bytes)
        .ok()
        .map(|e| e.header.update_seq)
}

/// Parse the cipher id out of a `ciphers/` or `trash/` envelope path.
fn cipher_id_of_envelope(path: &std::path::Path) -> Option<Uuid> {
    path.file_stem()?
        .to_str()
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Personal-vault fresh start: permanently remove every entry (live,
/// archived, trashed) plus folders and the tag store. Semantic meta
/// (settings, devices, collections, members, KDF, canaries) survives;
/// caches (index, integrity) update as usual. Refuses flipped (team)
/// spaces — entry-level delete is the space surface.
#[derive(Debug, Clone, serde::Serialize)]
pub struct EmptyReport {
    pub entries: usize,
    pub folders: usize,
    pub tags: usize,
}

/// Collection and trash-collection domains resolve to a collection id via
/// the salted dir map; flat domains are SGK-keyed admin surface.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum CipherDomain {
    Flat,
    Collection(String),
    TrashFlat,
    TrashCollection(String),
}

/// Report for the S3-7b team-shape flip.
/// Result of reading a cipher: either decrypted content or locked metadata.
pub enum CipherRead {
    Decrypted(Box<Cipher>),
    Locked(LockedCipherInfo),
}

/// Cipher metadata available when vault is locked.
pub struct LockedCipherInfo {
    pub id: Uuid,
    pub key_epoch: u64,
    pub update_seq: u64,
    pub tier: Option<Tier>,
    pub ciphertext_len: usize,
}

#[derive(Clone, Copy)]
pub struct CiphersView<'a>(pub(crate) &'a VaultHandle);

pub struct CiphersMut<'a>(pub(crate) &'a mut VaultHandle);

impl<'a> CiphersMut<'a> {
    pub fn as_view(&self) -> CiphersView<'_> {
        CiphersView(self.0)
    }

    /// Create a new folder.
    pub fn create_folder(&mut self, name: &str) -> Result<Uuid, BaluardError> {
        self.create_folder_with_parent(name, None)
    }

    /// Maximum folder nesting depth.
    const MAX_FOLDER_DEPTH: usize = 16;

    /// Create a new folder with optional parent.
    pub fn create_folder_with_parent(
        &mut self,
        name: &str,
        parent_id: Option<Uuid>,
    ) -> Result<Uuid, BaluardError> {
        if name.trim().is_empty() {
            return Err(
                crate::error::VaultError::Metadata("folder name cannot be empty".into()).into(),
            );
        }
        let trimmed = name.trim();
        let mut folders = self.as_view().list_folders()?;
        // Check for duplicate name within the same parent
        if folders
            .iter()
            .any(|f| f.name == trimmed && f.parent_id == parent_id)
        {
            return Err(crate::error::VaultError::Metadata(format!(
                "folder '{trimmed}' already exists"
            ))
            .into());
        }
        // Validate parent exists and check depth
        if let Some(pid) = parent_id {
            if !folders.iter().any(|f| f.id == pid) {
                return Err(
                    crate::error::VaultError::Metadata("parent folder not found".into()).into(),
                );
            }
            // Walk parent chain to check depth
            let mut depth = 1;
            let mut current = pid;
            while let Some(parent) = folders.iter().find(|f| f.id == current) {
                match parent.parent_id {
                    Some(gp) => {
                        depth += 1;
                        current = gp;
                    }
                    None => break,
                }
                if depth >= Self::MAX_FOLDER_DEPTH {
                    return Err(crate::error::VaultError::Metadata(format!(
                        "folder nesting too deep (max {})",
                        Self::MAX_FOLDER_DEPTH
                    ))
                    .into());
                }
            }
        }
        let id = Uuid::new_v4();
        folders.push(crate::vault::manifest::Folder {
            id,
            name: trimmed.to_string(),
            parent_id,
            icon: None,
        });
        self.as_view().save_folders(&folders)?;
        Ok(id)
    }

    /// Rename a folder by ID.
    pub fn rename_folder(&mut self, folder_id: Uuid, new_name: &str) -> Result<(), BaluardError> {
        if new_name.trim().is_empty() {
            return Err(
                crate::error::VaultError::Metadata("folder name cannot be empty".into()).into(),
            );
        }
        let mut folders = self.as_view().list_folders()?;
        let trimmed = new_name.trim();
        // Mirror create_folder_with_parent's uniqueness rule: a rename
        // must not mint a sibling with an identical name.
        let parent_id = folders
            .iter()
            .find(|f| f.id == folder_id)
            .ok_or_else(|| {
                BaluardError::from(crate::error::VaultError::NotFound(format!(
                    "folder {folder_id}"
                )))
            })?
            .parent_id;
        if folders
            .iter()
            .any(|f| f.id != folder_id && f.name == trimmed && f.parent_id == parent_id)
        {
            return Err(crate::error::VaultError::Metadata(format!(
                "folder '{trimmed}' already exists"
            ))
            .into());
        }
        folders
            .iter_mut()
            .find(|f| f.id == folder_id)
            .ok_or_else(|| {
                BaluardError::from(crate::error::VaultError::NotFound(format!(
                    "folder {folder_id}"
                )))
            })?
            .name = trimmed.to_string();
        self.as_view().save_folders(&folders)?;
        Ok(())
    }

    /// Delete a folder by ID. Cascades to child folders.
    /// All ciphers with this folder_id (or any child's) become unassigned.
    pub fn delete_folder(&mut self, folder_id: Uuid) -> Result<(), BaluardError> {
        // Collect this folder + all descendants
        let all_folders = self.as_view().list_folders()?;
        let ids_to_delete = collect_descendant_ids(folder_id, &all_folders);

        if !all_folders.iter().any(|f| f.id == folder_id) {
            return Err(BaluardError::from(crate::error::VaultError::NotFound(
                format!("folder {folder_id}"),
            )));
        }

        // Remove all collected folders (persist only after cipher unassignment succeeds)
        let mut folders = all_folders;
        folders.retain(|f| !ids_to_delete.contains(&f.id));

        // Unassign all ciphers in any of the deleted folders
        let cipher_ids = self.as_view().list_cipher_ids()?;
        for cipher_id in cipher_ids {
            // Collection-resident copies live outside the flat dir;
            // a hardcoded path left their folder_id dangling.
            let Some(file_path) = self.as_view().cipher_file_path(cipher_id) else {
                continue;
            };
            let existing_bytes = std::fs::read(&file_path)?;
            let existing_file = cipher::CipherFile {
                id: cipher_id,
                envelope_bytes: existing_bytes,
            };
            let _existing_envelope =
                crate::vault::envelope::deserialize(&existing_file.envelope_bytes)?;
            let existing_cipher = {
                let unlocked = match &self.0.state {
                    VaultState::Unlocked(u) => u,
                    VaultState::Locked => return Err(VaultError::Locked.into()),
                };
                // S3-7c: skip ciphers this device cannot resolve (a member
                // device cannot read personal-flat ciphers; the owning
                // device converges the folder unassignment for those).
                match self
                    .as_view()
                    .try_decrypt_cipher_at(unlocked, &file_path, &existing_file)
                {
                    Ok(c) => c,
                    Err(_) => continue,
                }
            };

            if existing_cipher
                .folder_id
                .is_some_and(|fid| ids_to_delete.contains(&fid))
            {
                // Reuse update_cipher to maintain all invariants (history, timestamps, etc.)
                let input = CipherInput {
                    name: existing_cipher.name.clone(),
                    folder_id: None, // unassign
                    collection_id: None,
                    kind: existing_cipher.kind.clone(),
                    favorite: existing_cipher.favorite,
                    reprompt: existing_cipher.reprompt,
                    notes: existing_cipher.notes.clone(),
                    custom_fields: existing_cipher.custom_fields.clone(),
                    created_at: Some(existing_cipher.created_at),
                    password_history: existing_cipher.password_history.clone(),
                    attachments: existing_cipher.attachments.clone(),
                    archived: existing_cipher.archived,
                    tags: existing_cipher.tags.clone(),
                };
                self.update_cipher(cipher_id, &input)?;
            }
        }

        // NOW remove folder from index (after all ciphers unassigned successfully)
        self.as_view().save_folders(&folders)?;

        Ok(())
    }

    /// Assign (or unassign) a live cipher to a collection by MOVING its
    /// file to the collection's scoped directory (plan P5: the path is
    /// the on-disk source of truth for membership, so the policy table
    /// can bind writes to collections). Trash is not assignable.
    pub fn assign_cipher_to_collection(
        &mut self,
        cipher_id: Uuid,
        collection_id: Option<Uuid>,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        // S3-7c review F7: resolve the target from the plaintext dir map —
        // no SGK needed, so granted members can move ciphers between
        // collections. A flat target stays admin-surface.
        let target_rel = match collection_id {
            Some(cid) => {
                let dirs = crate::vault::collections::load_dir_map(&self.0.path);
                let dir_name = dirs
                    .iter()
                    .find(|(_, id)| *id == cid)
                    .map(|(d, _)| d.clone())
                    .ok_or_else(|| {
                        VaultError::InvalidOperation("That collection no longer exists.".into())
                    })?;
                format!("ciphers/{dir_name}/{cipher_id}.enc")
            }
            None => format!("ciphers/{cipher_id}.enc"),
        };
        let Some(current) = self.as_view().cipher_file_path(cipher_id) else {
            // A trashed (or unknown) cipher cannot move.
            return Err(VaultError::CipherNotFound(cipher_id.to_string()).into());
        };
        // Write-scope gate (plan §4.4): a commit the local device cannot
        // authorize would be refused at pull time on every peer and wedge
        // the vault's sync, so the move is refused here, before any
        // commit exists. Owner/Admin bypass (structural access); a move
        // out of a collection needs write scope on the SOURCE collection
        // too — membership changes are collection writes in both
        // directions.
        // S3-7c review F7: one shared gate for both ends — a move is a
        // collection write on the SOURCE and the TARGET (membership
        // changes are collection writes in both directions). The gate
        // reads plaintext grant rows, so member devices run it too.
        let is_admin = matches!(
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
            Some(crate::vault::members::MemberRole::Owner)
                | Some(crate::vault::members::MemberRole::Admin)
        );
        if !is_admin {
            // Source-side: a nested path means the cipher currently lives
            // in a collection dir; a flat source is the admin surface and
            // the target-key derivation refuses members anyway.
            let source_cid = current
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|d| d.to_str())
                .and_then(|d| {
                    crate::vault::collections::load_dir_map(&self.0.path)
                        .into_iter()
                        .find(|(name, _)| name == d)
                        .map(|(_, id)| id)
                });
            if let Some(src) = source_cid {
                self.0.spaces().assert_collection_write(&src)?;
            }
            if let Some(dst) = collection_id {
                self.0.spaces().assert_collection_write(&dst)?;
            }
        }
        let target = self.0.path.join(target_rel);
        if current == target {
            // Converge crash residue in every OTHER key domain: a stale
            // copy with a lower seq (flat or any collection dir) is
            // removed; this target is the surviving copy.
            if let Some(c) = envelope_update_seq(current.as_path()) {
                let mut stale: Vec<std::path::PathBuf> = Vec::new();
                let flat = self.0.path.join(format!("ciphers/{cipher_id}.enc"));
                // Only a copy that PARSES with a lower seq is stale. An
                // unparseable twin may be a newer envelope version from
                // a newer client, never junk - resolution already skips
                // it, so it is left on disk.
                if flat != current
                    && flat.exists()
                    && envelope_update_seq(&flat).is_some_and(|f| f < c)
                {
                    stale.push(flat);
                }
                // Non-admins sweep only domains they hold write scope
                // on (a crashed move of their own strands a stale copy
                // their retry commit must delete under the BL0128
                // shadowing rule). Other members' domains stay an admin
                // surface.
                let dirs = if is_admin {
                    crate::vault::collections::load_dir_map(&self.0.path)
                } else {
                    crate::vault::collections::load_dir_map(&self.0.path)
                        .into_iter()
                        .filter(|(_, id)| self.0.spaces().assert_collection_write(id).is_ok())
                        .collect()
                };
                for (d, _) in dirs {
                    let p = self.0.path.join(format!("ciphers/{d}/{cipher_id}.enc"));
                    if p != current && p.exists() && envelope_update_seq(&p).is_some_and(|s| s < c)
                    {
                        stale.push(p);
                    }
                }
                if !stale.is_empty() {
                    for p in &stale {
                        let _ = std::fs::remove_file(p);
                    }
                    self.as_view().rebuild_index()?;
                }
            }
            return Ok(());
        }
        // Crash convergence: a prior interrupted move may have left both
        // key domains holding this id. Keep whichever copy is fresher;
        // never destroy a copy when a header is unreadable.
        if target.exists() {
            match (envelope_update_seq(&current), envelope_update_seq(&target)) {
                // Fresh target from a prior interrupted move: keep it,
                // drop the stale source.
                (Some(a), Some(b)) if b >= a => {
                    std::fs::remove_file(&current)?;
                    self.as_view().rebuild_index()?;
                    return Ok(());
                }
                // Source unreadable: the target may be the only good
                // copy. Refuse instead of moving at all.
                (None, Some(_)) | (None, None) => {
                    return Err(VaultError::InvalidOperation(
                        "This cipher's existing envelope is unreadable; sync to converge, then retry the move."
                            .into(),
                    )
                    .into());
                }
                // A stale target from an older interrupted move: the
                // move's own write below overwrites it.
                _ => {}
            }
        }
        // S3-7c: the path IS the key domain. A cross-domain move must
        // re-encrypt under the target domain's item key (same envelope
        // epoch, seq bumped): SGK-keyed bytes dropped into a collection
        // dir would be unreadable for everyone but admins, and
        // CK-keyed bytes restored to flat would be unreadable at all.
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let existing_file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: std::fs::read(&current)?,
        };
        let existing = self
            .as_view()
            .try_decrypt_cipher_at(unlocked, &current, &existing_file)?;
        let existing_envelope = crate::vault::envelope::deserialize(&existing_file.envelope_bytes)?;
        self.as_view()
            .ensure_item_schema_writable(unlocked, &current, &existing_file)?;
        // Fields clone rather than move: Cipher wipes on drop now.
        let input = CipherInput {
            name: existing.name.clone(),
            folder_id: existing.folder_id,
            collection_id: None,
            kind: existing.kind.clone(),
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            notes: existing.notes.clone(),
            custom_fields: existing.custom_fields.clone(),
            created_at: Some(existing.created_at),
            password_history: existing.password_history.clone(),
            attachments: existing.attachments.clone(),
            archived: existing.archived,
            tags: existing.tags.clone(),
        };
        let target_item_key = self.as_view().resolve_item_key(
            unlocked,
            &target,
            cipher_id,
            existing_envelope.header.key_epoch,
        )?;
        let env_version = self.0.write_envelope_version();
        let file = cipher::encrypt_cipher_with_version(
            env_version,
            self.0.vault_id,
            cipher_id,
            &input,
            &target_item_key,
            existing_envelope.header.key_epoch,
            existing_envelope.header.update_seq + 1,
        )?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        super::write_vault_file(&target, &file.envelope_bytes)?;
        std::fs::remove_file(&current)?;
        self.as_view().rebuild_index()?;
        self.0.record_integrity(
            &cipher_id.to_string(),
            existing_envelope.header.update_seq + 1,
        );
        Ok(())
    }

    /// Add a cipher (requires unlocked vault).
    pub fn add_cipher(&mut self, input: &CipherInput) -> Result<Uuid, BaluardError> {
        self.add_cipher_in_collection(input, None)
    }

    /// Add a cipher, optionally inside a collection (S3-7c). A collection
    /// cipher is keyed by that collection's content key, so granted
    /// members can create entries without any group key material; a flat
    /// (personal) cipher stays SGK-keyed and is an admin surface.
    pub fn add_cipher_in_collection(
        &mut self,
        input: &CipherInput,
        collection_id: Option<Uuid>,
    ) -> Result<Uuid, BaluardError> {
        let cipher_id = self.write_new_cipher(input, collection_id)?;
        self.as_view().rebuild_index()?;
        Ok(cipher_id)
    }

    /// Batch import add: same gates and on-disk result as
    /// [Self::add_cipher], minus the per-add index rebuild — that rebuild
    /// rescans the whole vault, so an N-record import with it is O(N²).
    /// The import loop calls [Self::rebuild_index] once at the end; until
    /// then the reader's set-equality staleness guard heals any read.
    pub fn add_cipher_batch(&mut self, input: &CipherInput) -> Result<Uuid, BaluardError> {
        self.write_new_cipher(input, None)
    }

    fn write_new_cipher(
        &mut self,
        input: &CipherInput,
        collection_id: Option<Uuid>,
    ) -> Result<Uuid, BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let validated_tags = CiphersView::validate_tags(&input.tags)?;
        let mut input = input.clone();
        input.tags = validated_tags;
        cipher::finalize_signing_key_metadata(&mut input.kind);
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let cipher_id = Uuid::new_v4();
        let file_path = match collection_id {
            None => self.0.path.join(format!("ciphers/{cipher_id}.enc")),
            Some(cid) => {
                self.0.spaces().assert_collection_write(&cid)?;
                // S3-7c: resolve the dir from the plaintext dir map — no
                // SGK needed, so members can create inside collections
                // they hold a write grant on.
                let dirs = crate::vault::collections::load_dir_map(&self.0.path);
                let dir_name = dirs
                    .iter()
                    .find(|(_, id)| *id == cid)
                    .map(|(d, _)| d.clone())
                    .ok_or_else(|| {
                        VaultError::InvalidOperation("That collection no longer exists.".into())
                    })?;
                self.0
                    .path
                    .join(format!("ciphers/{dir_name}/{cipher_id}.enc"))
            }
        };
        let item_key = self.as_view().resolve_item_key(
            unlocked,
            &file_path,
            cipher_id,
            unlocked.current_epoch,
        )?;

        let env_version = self.0.write_envelope_version();
        let file = cipher::encrypt_cipher_with_version(
            env_version,
            self.0.vault_id,
            cipher_id,
            &input,
            &item_key,
            unlocked.current_epoch, // epoch
            1,                      // update_seq
        )?;

        super::write_vault_file(&file_path, &file.envelope_bytes)?;
        self.0.record_integrity(&cipher_id.to_string(), 1);

        Ok(cipher_id)
    }

    /// Update an existing cipher (requires unlocked vault).
    /// Re-encrypts with incremented update_seq.
    pub fn update_cipher(
        &mut self,
        cipher_id: Uuid,
        input: &CipherInput,
    ) -> Result<(), BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let validated_tags = CiphersView::validate_tags(&input.tags)?;
        let mut input = input.clone();
        input.tags = validated_tags;
        cipher::finalize_signing_key_metadata(&mut input.kind);
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let file_path = self
            .as_view()
            .cipher_file_path(cipher_id)
            .ok_or_else(|| VaultError::NotFound(format!("cipher {cipher_id}")))?;

        // S3-7c review F2: a Read-grantee holds the CK wrap and could
        // re-encrypt an update locally, but peers refuse non-writable
        // cipher commits — the local gate must refuse first or the vault
        // wedges. Personal-flat ciphers stay an admin surface.
        if let CipherDomain::Collection(dir) = self.as_view().cipher_domain(&file_path) {
            let Some(cid) = self.as_view().collection_id_for_dir(&dir) else {
                return Err(BaluardError::from(VaultError::InvalidOperation(
                    "That entry's collection no longer exists.".into(),
                )));
            };
            self.0.spaces().assert_collection_write(&cid)?;
        }

        // Read existing envelope to get current update_seq and key_epoch
        let existing_bytes = std::fs::read(&file_path)?;
        let existing_file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: existing_bytes,
        };
        let existing_envelope = crate::vault::envelope::deserialize(&existing_file.envelope_bytes)?;
        let new_update_seq = existing_envelope.header.update_seq + 1;
        let key_epoch = existing_envelope.header.key_epoch;

        self.as_view()
            .ensure_item_schema_writable(unlocked, &file_path, &existing_file)?;

        // Read existing cipher to preserve created_at (S3-7c: domain-aware)
        let existing_cipher =
            self.as_view()
                .try_decrypt_cipher_at(unlocked, &file_path, &existing_file)?;

        let mut input_owned = input.clone();
        input_owned.created_at = Some(existing_cipher.created_at);

        // Auto-append old password to history if password changed
        let old_password = match &existing_cipher.kind {
            crate::types::CipherKind::Login(data) => data.password.clone(),
            _ => None,
        };
        let new_password = match &input_owned.kind {
            crate::types::CipherKind::Login(data) => data.password.clone(),
            _ => None,
        };
        if old_password.is_some() && old_password != new_password {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut history = existing_cipher.password_history.clone();
            history.push(crate::types::PasswordHistoryEntry {
                password: old_password.clone().unwrap_or_default(),
                last_used_date: now,
            });
            // Cap history at 10 entries (BW parity default is 5, but 10 is more practical)
            const MAX_PASSWORD_HISTORY: usize = 10;
            if history.len() > MAX_PASSWORD_HISTORY {
                history.drain(0..history.len() - MAX_PASSWORD_HISTORY);
            }
            input_owned.password_history = history;

            // Update password_revision_date on LoginData
            if let crate::types::CipherKind::Login(ref mut data) = input_owned.kind {
                data.password_revision_date = Some(now);
            }
        } else if input_owned.password_history.is_empty() {
            // History is append-only and core-managed: a caller-sent
            // empty list on an unchanged password preserves what the
            // vault already stores instead of wiping it.
            input_owned.password_history = existing_cipher.password_history.clone();
        }

        // Passkeys are core-managed like history: an update that omits
        // fido2_credentials (None) must not delete them; an explicit
        // empty list still means "remove all".
        if let (
            crate::types::CipherKind::Login(new_data),
            crate::types::CipherKind::Login(old_data),
        ) = (&mut input_owned.kind, &existing_cipher.kind)
        {
            if new_data.fido2_credentials.is_none() {
                new_data.fido2_credentials = old_data.fido2_credentials.clone();
            } else if let (Some(new_creds), Some(old_creds)) =
                (&mut new_data.fido2_credentials, &old_data.fido2_credentials)
            {
                // A redacted round-trip (the IPC kind strips key
                // material) must not overwrite live credentials with
                // keyless copies: inherit the stored secrets by id.
                for cred in new_creds.iter_mut() {
                    if (cred.private_key.is_none()
                        || cred.prf_key.is_none()
                        || cred.key_value.is_empty())
                        && let Some(stored) = old_creds
                            .iter()
                            .find(|c| c.credential_id == cred.credential_id)
                    {
                        if cred.private_key.is_none() {
                            cred.private_key = stored.private_key.clone();
                        }
                        if cred.prf_key.is_none() {
                            cred.prf_key = stored.prf_key.clone();
                        }
                        if cred.key_value.is_empty() {
                            cred.key_value = stored.key_value.clone();
                        }
                    }
                }
            }
        }

        let item_key = self
            .as_view()
            .resolve_item_key(unlocked, &file_path, cipher_id, key_epoch)?;

        let env_version = self.0.write_envelope_version();
        let file = cipher::encrypt_cipher_with_version(
            env_version,
            self.0.vault_id,
            cipher_id,
            &input_owned,
            &item_key,
            key_epoch,
            new_update_seq,
        )?;

        super::write_vault_file(&file_path, &file.envelope_bytes)?;
        self.as_view().rebuild_index()?;
        self.0
            .record_integrity(&cipher_id.to_string(), new_update_seq);

        Ok(())
    }

    /// Clone a cipher: duplicate with new UUID, empty password history, reset update_seq.
    pub fn clone_cipher(&mut self, cipher_id: Uuid) -> Result<Uuid, BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let file_path = self
            .as_view()
            .cipher_file_path(cipher_id)
            .ok_or_else(|| VaultError::NotFound(format!("cipher {cipher_id}")))?;

        let existing_file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: std::fs::read(&file_path)?,
        };
        // A clone re-encrypts typed: refuse when this build cannot model
        // the source, or the copy silently drops the newer fields.
        self.as_view()
            .ensure_item_schema_writable(unlocked, &file_path, &existing_file)?;
        let existing =
            self.as_view()
                .try_decrypt_cipher_at(unlocked, &file_path, &existing_file)?;

        // Fields clone rather than move: Cipher wipes on drop now.
        let input = CipherInput {
            name: existing.name.clone(),
            folder_id: existing.folder_id,
            collection_id: None,
            kind: existing.kind.clone(),
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            notes: existing.notes.clone(),
            custom_fields: existing.custom_fields.clone(),
            created_at: None,         // fresh timestamp for the clone
            password_history: vec![], // empty history for clone
            attachments: existing.attachments.clone(),
            archived: existing.archived,
            tags: existing.tags.clone(),
        };

        // add_cipher handles new UUID + encryption.
        // S3-7c review F8: the clone lands in the SAME key domain as its
        // source — cloning a collection cipher into the flat personal
        // surface would silently move the copy out of the collection (and
        // a member clone would fail outright on the SGK path).
        let source_collection = match self.as_view().cipher_domain(&file_path) {
            CipherDomain::Collection(dir) => self.as_view().collection_id_for_dir(&dir),
            _ => None,
        };
        self.add_cipher_in_collection(&input, source_collection)
    }

    /// Archive a cipher: sets `archived: true`, hides from main list.
    /// Re-encrypts with updated flag.
    pub fn archive_cipher(&mut self, cipher_id: Uuid) -> Result<(), BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let file_path = self
            .as_view()
            .cipher_file_path(cipher_id)
            .ok_or_else(|| VaultError::CipherNotFound(cipher_id.to_string()))?;

        let existing_file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: std::fs::read(&file_path)?,
        };
        let existing =
            self.as_view()
                .try_decrypt_cipher_at(unlocked, &file_path, &existing_file)?;

        if existing.archived {
            return Ok(()); // Already archived, idempotent
        }

        // Fields clone rather than move: Cipher wipes on drop now.
        let input = CipherInput {
            name: existing.name.clone(),
            folder_id: existing.folder_id,
            collection_id: None,
            kind: existing.kind.clone(),
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            notes: existing.notes.clone(),
            custom_fields: existing.custom_fields.clone(),
            created_at: Some(existing.created_at),
            password_history: existing.password_history.clone(),
            attachments: existing.attachments.clone(),
            archived: true,
            tags: existing.tags.clone(),
        };
        self.update_cipher(cipher_id, &input)
    }

    /// Unarchive a cipher: sets `archived: false`, restores to main list.
    pub fn unarchive_cipher(&mut self, cipher_id: Uuid) -> Result<(), BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        let file_path = self
            .as_view()
            .cipher_file_path(cipher_id)
            .ok_or_else(|| VaultError::CipherNotFound(cipher_id.to_string()))?;

        let existing_file = cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: std::fs::read(&file_path)?,
        };
        let existing =
            self.as_view()
                .try_decrypt_cipher_at(unlocked, &file_path, &existing_file)?;

        if !existing.archived {
            return Ok(()); // Already unarchived, idempotent
        }

        // Fields clone rather than move: Cipher wipes on drop now.
        let input = CipherInput {
            name: existing.name.clone(),
            folder_id: existing.folder_id,
            collection_id: None,
            kind: existing.kind.clone(),
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            notes: existing.notes.clone(),
            custom_fields: existing.custom_fields.clone(),
            created_at: Some(existing.created_at),
            password_history: existing.password_history.clone(),
            attachments: existing.attachments.clone(),
            archived: false,
            tags: existing.tags.clone(),
        };
        self.update_cipher(cipher_id, &input)
    }

    /// Create a new tag in the index (without assigning to any cipher).
    pub fn create_tag(&mut self, name: &str) -> Result<(), BaluardError> {
        let normalized = CiphersView::validate_tag(name)?;
        let mut tags = self.as_view().list_tags()?;
        // Case-insensitive check
        if tags.iter().any(|t| t.eq_ignore_ascii_case(&normalized)) {
            return Ok(()); // idempotent
        }
        tags.push(normalized);
        tags.sort();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let index = crate::vault::manifest::TagIndex {
            tags,
            updated_at: now,
        };

        self.as_view().save_tags_enc(&index)?;
        Ok(())
    }

    /// Rename a tag across all ciphers. Returns count of affected ciphers.
    pub fn rename_tag(&mut self, old: &str, new: &str) -> Result<usize, BaluardError> {
        let old_normalized = CiphersView::validate_tag(old)?;
        let new_normalized = CiphersView::validate_tag(new)?;
        if old_normalized == new_normalized {
            return Ok(0);
        }

        let metas = self.as_view().list_cipher_meta_full()?;
        let mut affected = 0usize;

        for meta in &metas {
            if meta
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&old_normalized))
            {
                // Tolerate an unreadable cipher: aborting mid-loop
                // leaves a half-applied rename and a stale index.
                let cipher = match self.as_view().get_cipher(meta.id) {
                    Ok(CipherRead::Decrypted(c)) => c,
                    _ => continue,
                };

                let mut updated_tags: Vec<String> = cipher
                    .tags
                    .iter()
                    .map(|t| {
                        if t.eq_ignore_ascii_case(&old_normalized) {
                            new_normalized.clone()
                        } else {
                            t.clone()
                        }
                    })
                    .collect();
                updated_tags.sort();
                updated_tags.dedup();

                // Fields clone rather than move: Cipher wipes on drop.
                let input = CipherInput {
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
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                    tags: updated_tags,
                };
                match self.update_cipher(meta.id, &input) {
                    Ok(()) => {}
                    Err(BaluardError::Vault(VaultError::ItemSchemaTooNew(_))) => {
                        // A newer-schema entry stays untouched rather than aborting the
                        // bulk operation half-applied.
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                affected += 1;
            }
        }

        self.as_view().rebuild_tag_index()?;
        Ok(affected)
    }

    /// Delete a tag from all ciphers. Returns count of affected ciphers.
    pub fn delete_tag(&mut self, name: &str) -> Result<usize, BaluardError> {
        let normalized = CiphersView::validate_tag(name)?;

        let metas = self.as_view().list_cipher_meta_full()?;
        let mut affected = 0usize;

        for meta in &metas {
            if meta
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case(&normalized))
            {
                let cipher = match self.as_view().get_cipher(meta.id) {
                    Ok(CipherRead::Decrypted(c)) => c,
                    _ => continue,
                };

                let updated_tags: Vec<String> = cipher
                    .tags
                    .iter()
                    .filter(|t| !t.eq_ignore_ascii_case(&normalized))
                    .cloned()
                    .collect();

                // Fields clone rather than move: Cipher wipes on drop.
                let input = CipherInput {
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
                    attachments: cipher.attachments.clone(),
                    archived: cipher.archived,
                    tags: updated_tags,
                };
                match self.update_cipher(meta.id, &input) {
                    Ok(()) => {}
                    Err(BaluardError::Vault(VaultError::ItemSchemaTooNew(_))) => {
                        // A newer-schema entry stays untouched rather than aborting the
                        // bulk operation half-applied.
                        continue;
                    }
                    Err(e) => return Err(e),
                }
                affected += 1;
            }
        }

        self.as_view().rebuild_tag_index()?;
        Ok(affected)
    }
}

impl<'a> CiphersView<'a> {
    /// Maximum stored entries (FIFO cap).
    const MAX_GENERATOR_HISTORY: usize = 100;
    /// Maximum entries returned to UI.
    const DISPLAY_GENERATOR_HISTORY: usize = 67;

    /// Load encrypted generator history from meta/generator-history.enc.
    /// Returns empty vec if file doesn't exist yet.
    pub fn load_generator_history(
        &self,
    ) -> Result<Vec<crate::types::GeneratorHistoryEntry>, BaluardError> {
        let enc_path = self.0.path.join("meta/generator-history.enc");
        if !enc_path.exists() {
            return Ok(vec![]);
        }
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_generator_history_key(unlocked.root()?.as_bytes())
            .map_err(|e| VaultError::Metadata(format!("generator history key derivation: {e}")))?;
        let data = std::fs::read(&enc_path)?;
        let envelope = crate::vault::envelope::deserialize(&data)?;
        let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
        let entries: Vec<crate::types::GeneratorHistoryEntry> = serde_json::from_slice(&decrypted)
            .map_err(|e| VaultError::Metadata(format!("generator history decrypt parse: {e}")))?;
        Ok(entries)
    }

    /// Append a generator history entry, enforce FIFO cap, persist.
    /// Returns the updated list (capped to DISPLAY_GENERATOR_HISTORY).
    pub fn add_generator_history_entry(
        &self,
        entry: crate::types::GeneratorHistoryEntry,
    ) -> Result<Vec<crate::types::GeneratorHistoryEntry>, BaluardError> {
        let mut history = self.load_generator_history()?;
        history.push(entry);
        // FIFO cap: trim oldest
        if history.len() > Self::MAX_GENERATOR_HISTORY {
            history.drain(0..history.len() - Self::MAX_GENERATOR_HISTORY);
        }
        self.save_generator_history(&history)?;
        // Return display-capped slice (latest first)
        let display = Self::display_slice(&history);
        Ok(display)
    }

    /// Clear all generator history (deletes the encrypted file).
    pub fn clear_generator_history(&self) -> Result<(), BaluardError> {
        let enc_path = self.0.path.join("meta/generator-history.enc");
        if enc_path.exists() {
            std::fs::remove_file(&enc_path)?;
        }
        Ok(())
    }

    /// Get latest DISPLAY_GENERATOR_HISTORY entries (newest first).
    pub fn list_generator_history_display(
        &self,
    ) -> Result<Vec<crate::types::GeneratorHistoryEntry>, BaluardError> {
        let history = self.load_generator_history()?;
        Ok(Self::display_slice(&history))
    }

    /// Merge histories from two sync sides by timestamp, dedupe, cap at MAX.
    /// Returns merged list sorted newest-first.
    ///
    /// **Not yet wired into the sync engine.** Currently, `generator-history.enc`
    /// is treated as an opaque AEAD blob by git merge (last-writer-wins on
    /// binary conflict). This function is kept as a utility for when the sync
    /// engine gains a decrypt-merge-reencrypt path for vault metadata files.
    pub fn merge_generator_history(
        local: &[crate::types::GeneratorHistoryEntry],
        remote: &[crate::types::GeneratorHistoryEntry],
    ) -> Vec<crate::types::GeneratorHistoryEntry> {
        use std::collections::HashSet;
        let mut seen: HashSet<(String, u64)> = HashSet::new();
        let mut merged: Vec<crate::types::GeneratorHistoryEntry> = Vec::new();
        // Interleave newest-first
        let mut all: Vec<&crate::types::GeneratorHistoryEntry> =
            local.iter().chain(remote.iter()).collect();
        all.sort_by_key(|b| std::cmp::Reverse(b.created_at));
        for entry in all {
            let key = (entry.value.clone(), entry.created_at);
            if seen.insert(key) {
                merged.push(entry.clone());
            }
            if merged.len() >= Self::MAX_GENERATOR_HISTORY {
                break;
            }
        }
        merged
    }

    /// Save generator history to meta/generator-history.enc (atomic write).
    pub(crate) fn save_generator_history(
        &self,
        entries: &[crate::types::GeneratorHistoryEntry],
    ) -> Result<(), BaluardError> {
        if entries.is_empty() {
            return self.clear_generator_history();
        }
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_generator_history_key(unlocked.root()?.as_bytes())
            .map_err(|e| VaultError::Metadata(format!("generator history key derivation: {e}")))?;
        let json = serde_json::to_vec(entries)
            .map_err(|e| VaultError::Metadata(format!("generator history serialization: {e}")))?;
        let enc_path = self.0.path.join("meta/generator-history.enc");
        self.0
            .encrypt_and_write_meta(&key, &json, &enc_path, unlocked.current_epoch)?;
        Ok(())
    }

    /// Return the display-capped slice of history (newest first).
    fn display_slice(
        history: &[crate::types::GeneratorHistoryEntry],
    ) -> Vec<crate::types::GeneratorHistoryEntry> {
        let start = history
            .len()
            .saturating_sub(Self::DISPLAY_GENERATOR_HISTORY);
        let mut slice: Vec<_> = history[start..].to_vec();
        slice.reverse(); // newest first
        slice
    }

    // ── Folder CRUD ──

    /// List all folders. P5b per-fact layout: one encrypted file per folder
    /// (`meta/folders/<uuid>.enc`). Falls back to the legacy single-envelope
    /// `meta/folders.enc`, then plaintext `folders.json` (migration on next
    /// save).
    pub fn list_folders(&self) -> Result<Vec<crate::vault::manifest::Folder>, BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_folders_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("folders key derivation: {e}")))?;

        // Per-fact layout: one file per folder, sorted by id for stable order.
        // Foreign entries (temp files, dotfiles, junk) are skipped with a
        // warning; reads NEVER delete anything — legacy migration happens on
        // write only. An empty/invalid per-fact dir falls through to the
        // legacy file rather than wiping it.
        let dir = self.0.path.join("meta/folders");
        if dir.exists() {
            let mut folders = Vec::new();
            let mut saw_valid_file = false;
            for entry in std::fs::read_dir(&dir)
                .map_err(|e| VaultError::Metadata(format!("folders listing: {e}")))?
            {
                let entry =
                    entry.map_err(|e| VaultError::Metadata(format!("folders read: {e}")))?;
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with('.') || !entry.file_type().map(|t| t.is_file()).unwrap_or(false)
                {
                    continue;
                }
                if path.extension().map(|e| e != "enc").unwrap_or(true) {
                    continue;
                }
                let stem_ok = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse::<Uuid>().ok())
                    .is_some();
                if !stem_ok {
                    continue;
                }
                saw_valid_file = true;
                // Rotation coverage reads this listing: one damaged
                // per-fact file must PROPAGATE (a silent skip would
                // strand that folder at the old epoch). The save_folders
                // rewrite heals the file once the vault is readable.
                let data = std::fs::read(&path)?;
                let envelope = crate::vault::envelope::deserialize(&data)?;
                let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
                let folder: crate::vault::manifest::Folder = serde_json::from_slice(&decrypted)
                    .map_err(|e| VaultError::Metadata(format!("folder decrypt parse: {e}")))?;
                folders.push(folder);
            }
            if saw_valid_file {
                folders.sort_by_key(|f| f.id);
                return Ok(folders);
            }
            // Zero valid files → treat as no per-fact layout; legacy below.
        }

        // Legacy single-envelope fallback.
        let enc_path = self.0.path.join("meta/folders.enc");
        if enc_path.exists() {
            let data = std::fs::read(&enc_path)?;
            let envelope = crate::vault::envelope::deserialize(&data)?;
            let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
            let folders: Vec<crate::vault::manifest::Folder> =
                serde_json::from_slice(&decrypted)
                    .map_err(|e| VaultError::Metadata(format!("folders decrypt parse: {e}")))?;
            // Cleanup stale plaintext if encrypted version decrypts cleanly
            let _ = std::fs::remove_file(self.0.path.join("meta/folders.json"));
            return Ok(folders);
        }
        // Legacy fallback: plaintext folders.json
        let json_path = self.0.path.join("meta/folders.json");
        if json_path.exists() {
            let data = std::fs::read_to_string(&json_path)?;
            let folders: Vec<crate::vault::manifest::Folder> = serde_json::from_str(&data)
                .map_err(|e| VaultError::Metadata(format!("folders parse: {e}")))?;
            return Ok(folders);
        }
        Ok(Vec::new())
    }

    /// Save folders to disk (P5b per-fact layout: one encrypted file per
    /// folder). Skip-if-unchanged: an identical folder entry is NOT rewritten
    /// (random nonces would otherwise churn every file on every mutation —
    /// the multi-writer conflict pattern P5 exists to kill). Orphaned files
    /// from deleted folders are pruned. The legacy single-envelope and
    /// plaintext files are removed once per-fact files exist.
    pub(crate) fn save_folders(
        &self,
        folders: &[crate::vault::manifest::Folder],
    ) -> Result<(), BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_folders_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("folders key derivation: {e}")))?;
        let dir = self.0.path.join("meta/folders");
        std::fs::create_dir_all(&dir)?;

        for folder in folders {
            let json = serde_json::to_vec(folder)
                .map_err(|e| VaultError::Metadata(format!("folder serialization: {e}")))?;
            let path = dir.join(format!("{}.enc", folder.id));
            let changed = match std::fs::read(&path) {
                Ok(bytes) => match crate::vault::envelope::deserialize(&bytes)
                    .map_err(BaluardError::from)
                    .and_then(|envelope| {
                        crate::crypto::aead::decrypt(&key, &envelope).map_err(BaluardError::from)
                    }) {
                    Ok(existing) => existing.as_slice() != json.as_slice(),
                    Err(_) => true, // corrupt — rewrite
                },
                Err(_) => true, // new folder
            };
            if changed {
                self.0
                    .encrypt_and_write_meta(&key, &json, &path, unlocked.current_epoch)?;
            }
        }

        // Prune files whose folder no longer exists.
        let keep: std::collections::HashSet<Uuid> = folders.iter().map(|f| f.id).collect();
        for entry in std::fs::read_dir(&dir)
            .map_err(|e| VaultError::Metadata(format!("folders prune listing: {e}")))?
        {
            let entry = entry.map_err(|e| VaultError::Metadata(format!("folders prune: {e}")))?;
            let stem = entry
                .path()
                .file_stem()
                .map(|s| s.to_string_lossy().to_string());
            if let Ok(id) = stem.as_deref().unwrap_or("").parse::<Uuid>()
                && !keep.contains(&id)
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        // Migration: the per-fact dir is authoritative now; drop the legacy
        // single-envelope and any stale plaintext.
        let _ = std::fs::remove_file(self.0.path.join("meta/folders.enc"));
        let _ = std::fs::remove_file(self.0.path.join("meta/folders.json"));
        Ok(())
    }

    /// List cipher IDs from filenames in ciphers/ directory.
    /// The on-disk path for an active cipher file: the personal flat
    /// path, or the collection-scoped directory when the entry was
    /// assigned to a salted collection (plan P5). Trash is not probed
    /// here; callers handle trash separately.
    pub fn cipher_file_path(&self, cipher_id: Uuid) -> Option<std::path::PathBuf> {
        let flat = self.0.path.join(format!("ciphers/{cipher_id}.enc"));
        let dirs = crate::vault::collections::load_dir_map(&self.0.path);
        let scoped = dirs.iter().find_map(|(d, _)| {
            let p = self.0.path.join(format!("ciphers/{d}/{cipher_id}.enc"));
            p.exists().then_some(p)
        });
        match (flat.exists(), scoped) {
            // Crash mid-move left both key domains holding this id: the
            // greater update_seq is the surviving copy.
            (true, Some(scoped)) => {
                let flat_seq = envelope_update_seq(&flat);
                let scoped_seq = envelope_update_seq(&scoped);
                match (flat_seq, scoped_seq) {
                    (Some(a), Some(b)) if b > a => Some(scoped),
                    // A corrupt flat copy must not shadow the parseable
                    // collection copy.
                    (None, Some(_)) => Some(scoped),
                    _ => Some(flat),
                }
            }
            (true, None) => Some(flat),
            (false, Some(scoped)) => Some(scoped),
            (false, None) => None,
        }
    }

    /// Cipher ids this device can actually resolve: everything for an
    /// admin (or pre-flip) device; only wrap-covered collection ciphers
    /// for a flipped member. Review F4: the heal/rebuild scan set MUST
    /// equal the staleness scan set, or every list re-heals forever.
    pub(crate) fn scannable_cipher_ids(
        &self,
        unlocked: &UnlockedState,
    ) -> Result<Vec<Uuid>, BaluardError> {
        if unlocked.holds_root() {
            return self.list_cipher_ids();
        }
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id);
        let mut ids = Vec::new();
        for (dir, cid) in crate::vault::collections::load_dir_map(&self.0.path) {
            let wrap_covers = member_id.is_some_and(|m| {
                crate::vault::collections::grant_wrap_path(&self.0.path, &cid, &m).exists()
            });
            if wrap_covers {
                ids.extend(self.list_cipher_ids_in_dir(&dir)?);
            }
        }
        Ok(ids)
    }

    /// S3-7c / 4.8: fill each meta's collection id from the on-disk
    /// path (index contents can predate the field). Review F6: one
    /// dir-map parse per list and one stat per unresolved meta — never
    /// per-cipher directory scans. Flat ciphers stay None (correct:
    /// they have no collection).
    fn fill_collection_ids(&self, metas: &mut [crate::types::CipherMeta]) {
        let dirs = crate::vault::collections::load_dir_map(&self.0.path);
        if dirs.is_empty() {
            return;
        }
        for meta in metas.iter_mut() {
            if meta.collection_id.is_some() {
                continue;
            }
            for (dir, cid) in &dirs {
                if self
                    .0
                    .path
                    .join(format!("ciphers/{dir}/{}.enc", meta.id))
                    .exists()
                {
                    meta.collection_id = Some(*cid);
                    break;
                }
            }
        }
    }

    /// Cipher ids inside one collection directory (`ciphers/<dir>/`).
    pub fn list_cipher_ids_in_dir(&self, dir: &str) -> Result<Vec<Uuid>, BaluardError> {
        let dir_path = self.0.path.join("ciphers").join(dir);
        if !dir_path.is_dir() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for inner in std::fs::read_dir(&dir_path)?.flatten() {
            if let Some(id_str) = inner.file_name().to_string_lossy().strip_suffix(".enc")
                && let Ok(id) = Uuid::parse_str(id_str)
            {
                ids.push(id);
            }
        }
        Ok(ids)
    }

    pub fn list_cipher_ids(&self) -> Result<Vec<Uuid>, BaluardError> {
        let ciphers_dir = self.0.path.join("ciphers");
        if !ciphers_dir.exists() {
            return Ok(Vec::new());
        }

        let mut ids = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let push = |ids: &mut Vec<Uuid>, seen: &mut std::collections::HashSet<Uuid>, raw: &str| {
            if let Some(id_str) = raw.strip_suffix(".enc")
                && let Ok(id) = Uuid::parse_str(id_str)
            {
                // The same UUID can exist both flat and in a
                // collection dir (a grantee can plant a copy); the
                // index must list it once.
                if seen.insert(id) {
                    ids.push(id);
                }
            }
        };
        for entry in std::fs::read_dir(&ciphers_dir)?.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if entry.path().is_dir() {
                // Collection-scoped directory: recurse one level.
                for inner in std::fs::read_dir(entry.path())?.flatten() {
                    let inner_name = inner.file_name().to_string_lossy().to_string();
                    push(&mut ids, &mut seen, &inner_name);
                }
                continue;
            }
            push(&mut ids, &mut seen, &name);
        }
        Ok(ids)
    }

    /// List cipher metadata (requires unlocked vault for full CipherMeta).
    /// Decrypts from index.enc if available, otherwise auto-heals by scanning directory.
    /// List cipher metadata (non-archived only). Requires unlocked vault.
    /// Decrypts from index.enc if available, otherwise auto-heals.
    pub fn list_cipher_meta(&self) -> Result<Vec<crate::types::CipherMeta>, BaluardError> {
        Ok(self
            .list_cipher_meta_full()?
            .into_iter()
            .filter(|m| !m.archived)
            .collect())
    }

    /// List ALL cipher metadata (including archived). Exposed for export, health, and sync.
    /// Metas plus the count of on-disk entries this build cannot decrypt
    /// (foreign epoch, unknown kind, corrupt envelope). The count rides
    /// `vault.list_full` so old clients can tell the user an update is
    /// needed instead of silently hiding entries.
    pub fn list_cipher_meta_full_with_skipped(
        &self,
    ) -> Result<(Vec<crate::types::CipherMeta>, usize), BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        // S3-7c: member devices list only what they can resolve — ciphers
        // inside collections they hold a wrap for. The staleness scan and
        // the heal both use that scope; personal-flat ciphers are invisible.
        let scan_ids = self.scannable_cipher_ids(unlocked)?;
        let member_scope: Option<std::collections::HashSet<Uuid>> = if unlocked.holds_root() {
            None
        } else {
            Some(scan_ids.iter().copied().collect())
        };

        // Try reading from the (possibly sharded) index. Missing or corrupt
        // shards → None → auto-heal rebuild below.
        if let Ok(index_key) = crate::crypto::hkdf_derive::derive_index_key(&unlocked.meta_ikm())
            && let Some((ciphers, skipped)) =
                index::read_sharded(self.0.vault_id, &self.0.path.join("meta"), &index_key)
        {
            // P5b staleness guard: the index is local-only, and pulled
            // ciphers land on disk without touching it. A cheap directory
            // scan detects disk/index divergence — SET equality, not just
            // counts (an add+delete swap keeps counts equal). On mismatch
            // fall through to the auto-heal rebuild instead of showing a
            // stale list. S3-7c: a member compares against its own
            // readable scope, not the whole disk.
            let scan: Result<Vec<Uuid>, BaluardError> = match &member_scope {
                Some(set) => Ok(set.iter().copied().collect()),
                None => self.list_cipher_ids(),
            };
            match scan {
                Ok(mut disk_ids) => {
                    let mut indexed: Vec<uuid::Uuid> = ciphers
                        .iter()
                        .map(|m| m.id)
                        .chain(skipped.iter().copied())
                        .collect();
                    disk_ids.sort_unstable();
                    indexed.sort_unstable();
                    if disk_ids == indexed {
                        let mut metas = ciphers;
                        self.fill_collection_ids(&mut metas);
                        return Ok((metas, skipped.len()));
                    }
                }
                // Cannot scan — trust the index rather than showing nothing.
                Err(_) => {
                    let mut metas = ciphers;
                    self.fill_collection_ids(&mut metas);
                    return Ok((metas, skipped.len()));
                }
            }
        }
        // Review F4: scan the SAME id set the staleness guard compared
        // against, so the rebuilt index matches on the next read.
        let ids = if unlocked.holds_root() {
            self.list_cipher_ids()?
        } else {
            scan_ids.clone()
        };
        let dirs = crate::vault::collections::load_dir_map(&self.0.path);
        let mut metas = Vec::with_capacity(ids.len());
        let mut skipped: Vec<uuid::Uuid> = Vec::new();

        for id in ids {
            let Some(file_path) = self.cipher_file_path(id) else {
                // An id the dir map cannot place counts as unreadable: skipping it
                // silently would permanently diverge the index from disk.
                skipped.push(id);
                continue;
            };
            let file_dir = file_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|n| n.to_string());
            let envelope_bytes = std::fs::read(&file_path)?;
            let file = cipher::CipherFile { id, envelope_bytes };

            let c = match self.try_decrypt_cipher_at(unlocked, &file_path, &file) {
                Ok(c) => c,
                Err(crate::error::BaluardError::Vault(crate::error::VaultError::CrossEpoch {
                    envelope_epoch,
                    held_epoch,
                })) => {
                    // Cipher at a key epoch the held RootKey/SGK cannot reach.
                    // Previously this was silently `continue`d, which made the
                    // entry vanish from vault.list with no signal. Surface it
                    // so the user knows a re-sync / device refresh is needed
                    // (B-2 fix). Still skip rather than fail the whole list —
                    // a vault with one stray remote blob should still render.
                    eprintln!(
                        "warning: cipher {id} at epoch {envelope_epoch} cannot be decrypted with held epoch {held_epoch}; skipping from index",
                    );
                    skipped.push(id);
                    continue;
                }
                Err(e) => {
                    // Genuine corrupt envelope / IO error: log and skip rather
                    // than abort the whole index (graceful degradation), but
                    // keep this path noisy so it does not hide silent loss.
                    eprintln!("warning: cipher {id} skipped during index build: {e}");
                    skipped.push(id);
                    continue;
                }
            };

            let username = match &c.kind {
                crate::types::CipherKind::Login(data) => data.username.clone(),
                _ => None,
            };
            let expires_at = match &c.kind {
                crate::types::CipherKind::SigningKey(data) => data.expires_at,
                _ => None,
            };

            metas.push(crate::types::CipherMeta {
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
                collection_id: dirs
                    .iter()
                    .find(|(name, _)| Some(name) == file_dir.as_ref())
                    .map(|(_, id)| *id),
                expires_at,
            });
        }

        // Save healed index (P5b: sharded, like rebuild_index)
        if let Ok(index_key) = crate::crypto::hkdf_derive::derive_index_key(&unlocked.meta_ikm()) {
            let index_dir = self.0.path.join("meta");
            let _ = index::write_sharded(
                self.0.vault_id,
                &metas,
                &index_key,
                unlocked.current_epoch,
                &index_dir,
                &skipped,
            );
        }

        Ok((metas, skipped.len()))
    }

    pub fn list_cipher_meta_full(&self) -> Result<Vec<crate::types::CipherMeta>, BaluardError> {
        self.list_cipher_meta_full_with_skipped().map(|(m, _)| m)
    }

    /// P3: adopt this device's fresh Root Key wrap from the committed rekey
    /// transaction for the CURRENT epoch (`meta/rekey/<epoch>.txn`).
    ///
    /// A survivor of a rotation committed by another device holds a stale
    /// (revocation flow) keywrap; the transaction distributed with the
    /// rotation carries an HPKE wrap of the new Root Key for every remaining
    /// enrolled device. Adoption is epoch-bound (file name == transaction
    /// epoch == current canary epoch) and fail-closed: any mismatch returns
    /// None and the original unlock error stands.
    /// Old and new item keys for one cipher across a root rotation,
    /// domain-aware (S3-7c). Flat ciphers re-key under the new Root Key's
    /// SGK; collection ciphers keep the SAME content key (CK values are
    /// rotation-invariant) and re-derive at the new epoch, so member
    /// grant wraps stay valid and the member's access survives rotation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rotation_item_keys(
        &self,
        unlocked: &UnlockedState,
        old_root: &RootKey,
        file_path: &Path,
        file: &cipher::CipherFile,
        old_epoch: u64,
        new_epoch: u64,
        new_root: &RootKey,
    ) -> Result<(ItemKey, ItemKey), BaluardError> {
        match self.cipher_domain(file_path) {
            CipherDomain::Flat | CipherDomain::TrashFlat => Ok((
                Self::derive_item_key_from_root(old_root, file.id, old_epoch),
                Self::derive_item_key_from_root(new_root, file.id, new_epoch),
            )),
            CipherDomain::Collection(dir) | CipherDomain::TrashCollection(dir) => {
                let Some(cid) = self.collection_id_for_dir(&dir) else {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "That entry's collection no longer exists.".into(),
                    )));
                };
                let ck = self.resolve_ck(unlocked, &cid)?;
                Ok((
                    crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                        &ck, file.id, old_epoch,
                    ),
                    crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                        &ck, file.id, new_epoch,
                    ),
                ))
            }
        }
    }

    /// Derive an item key from the cached Space Group Key in UnlockedState.
    /// DESIGN-3: Uses the SGK already held in UnlockedState, avoiding redundant derivation.
    ///
    /// Routes through the checked `try_derive_item_key` so a cipher at a key
    /// epoch the held SGK cannot reach surfaces as a typed `CrossEpoch` error
    /// instead of (a) panicking in debug builds or (b) silently deriving the
    /// wrong key in release builds and failing the downstream AEAD check,
    /// which the index rebuild then dropped with no signal (B-2 fix).
    fn derive_item_key_from_sgk(
        sgk: &crate::keys::hierarchy::SpaceGroupKey,
        cipher_id: Uuid,
        epoch: u64,
    ) -> Result<ItemKey, BaluardError> {
        sgk.try_derive_item_key(cipher_id, epoch).ok_or_else(|| {
            VaultError::CrossEpoch {
                envelope_epoch: epoch,
                held_epoch: sgk.epoch(),
            }
            .into()
        })
    }

    /// Fallback: derive item key from RootKey by first deriving an SGK.
    /// Used only when we have a RootKey but no cached SGK (e.g., verify_root_key).
    pub(crate) fn derive_item_key_from_root(
        root_key: &RootKey,
        cipher_id: Uuid,
        epoch: u64,
    ) -> ItemKey {
        let sgk = crate::keys::hierarchy::SpaceGroupKey::derive_from_root_key(root_key, epoch);
        sgk.derive_item_key(cipher_id, epoch)
    }

    // ── S3-7c: cipher key domain ────────────────────────────────────
    //
    // A cipher's item key follows its location: flat paths (personal
    // ciphers) are keyed by the SGK and stay an admin surface; ciphers
    // inside a collection directory are keyed by that collection's
    // content key, so granted members holding only their per-member CK
    // wrap can decrypt without any group or root key material. Trash
    // preserves the origin directory so restore is always same-domain.

    pub(crate) fn cipher_domain(&self, file_path: &Path) -> CipherDomain {
        let rel = file_path.strip_prefix(&self.0.path).unwrap_or(file_path);
        let segs: Vec<&str> = rel.iter().map(|s| s.to_str().unwrap_or("")).collect();
        match segs.as_slice() {
            ["ciphers", dir, _] => CipherDomain::Collection((*dir).to_string()),
            ["trash", dir, _] => CipherDomain::TrashCollection((*dir).to_string()),
            ["trash", _] => CipherDomain::TrashFlat,
            _ => CipherDomain::Flat,
        }
    }

    pub(crate) fn collection_id_for_dir(&self, dir: &str) -> Option<Uuid> {
        crate::vault::collections::load_dir_map(&self.0.path)
            .into_iter()
            .find(|(name, _)| name == dir)
            .map(|(_, id)| id)
    }

    /// The trash location for a cipher, mirroring its origin layout.
    /// Falls back to scanning trash/ subdirectories directly, so entries
    /// trashed from a since-deleted collection stay reachable (review
    /// F12) until purge removes them.
    pub(crate) fn trash_file_path(&self, cipher_id: Uuid) -> Option<std::path::PathBuf> {
        let flat = self.0.path.join(format!("trash/{cipher_id}.enc"));
        if flat.exists() {
            return Some(flat);
        }
        for (d, _) in crate::vault::collections::load_dir_map(&self.0.path) {
            let p = self.0.path.join(format!("trash/{d}/{cipher_id}.enc"));
            if p.exists() {
                return Some(p);
            }
        }
        // Ghost fallback: any trash subdirectory not backed by a live
        // collection def.
        let trash_dir = self.0.path.join("trash");
        for entry in std::fs::read_dir(&trash_dir).ok()?.flatten() {
            if !entry.path().is_dir() {
                continue;
            }
            let p = entry.path().join(format!("{cipher_id}.enc"));
            if p.exists() {
                return Some(p);
            }
        }
        None
    }

    /// Resolve one collection's content key for THIS device: admins (and
    /// pre-flip members holding the SGK) unwrap it from the collection
    /// file; flipped members open their per-member grant wrap with their
    /// identity wrapping secret.
    fn resolve_ck(
        &self,
        unlocked: &UnlockedState,
        collection_id: &Uuid,
    ) -> Result<Zeroizing<[u8; 32]>, BaluardError> {
        if let Ok(sgk) = unlocked.sgk() {
            let (file, _) =
                crate::vault::collections::open_collection(&self.0.path, sgk, collection_id)?;
            return crate::vault::collections::unwrap_ck(&file, sgk);
        }
        let identity = unlocked.identity.as_ref().ok_or_else(|| {
            BaluardError::from(VaultError::InvalidOperation(
                "this entry's collection key is not available on this device".into(),
            ))
        })?;
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                BaluardError::from(VaultError::InvalidOperation(
                    "this device is not bound to a Space member".into(),
                ))
            })?;
        crate::vault::collections::open_grant_wrap_with_hybrid(
            &self.0.path,
            collection_id,
            &member_id,
            identity.wrapping_secret(),
            Some(&identity.hybrid_wrapping_secret_bytes()[..]),
        )
        .or_else(|_| {
            // S4-2: no direct grant wrap — try the group chain (gkwrap →
            // GK → ckwrap) across every group that names this member and
            // holds a live ckwrap for the collection.
            for (gid, members) in crate::vault::collections::load_group_memberships(&self.0.path) {
                if !members.contains(&member_id) {
                    continue;
                }
                if let Ok(ck) = crate::vault::groups::open_ck_through_group_with_hybrid(
                    &self.0.path,
                    &gid,
                    collection_id,
                    &member_id,
                    identity.wrapping_secret(),
                    Some(&identity.hybrid_wrapping_secret_bytes()[..]),
                ) {
                    return Ok(ck);
                }
            }
            crate::vault::collections::open_grant_wrap_with_hybrid(
                &self.0.path,
                collection_id,
                &member_id,
                identity.wrapping_secret(),
                Some(&identity.hybrid_wrapping_secret_bytes()[..]),
            )
        })
    }

    /// Derive the item key for a cipher at its on-disk location.
    pub(crate) fn resolve_item_key(
        &self,
        unlocked: &UnlockedState,
        file_path: &Path,
        cipher_id: Uuid,
        epoch: u64,
    ) -> Result<ItemKey, BaluardError> {
        match self.cipher_domain(file_path) {
            CipherDomain::Flat => {
                let sgk = unlocked.sgk()?;
                sgk.try_derive_item_key(cipher_id, epoch).ok_or_else(|| {
                    BaluardError::from(VaultError::CrossEpoch {
                        envelope_epoch: epoch,
                        held_epoch: sgk.epoch(),
                    })
                })
            }
            CipherDomain::Collection(dir) => {
                let Some(cid) = self.collection_id_for_dir(&dir) else {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "That entry's collection no longer exists.".into(),
                    )));
                };
                let ck = self.resolve_ck(unlocked, &cid)?;
                Ok(
                    crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                        &ck, cipher_id, epoch,
                    ),
                )
            }
            CipherDomain::TrashCollection(dir) => {
                let Some(cid) = self.collection_id_for_dir(&dir) else {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "That entry's collection no longer exists.".into(),
                    )));
                };
                let ck = self.resolve_ck(unlocked, &cid)?;
                Ok(
                    crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                        &ck, cipher_id, epoch,
                    ),
                )
            }
            CipherDomain::TrashFlat => {
                let sgk = unlocked.sgk()?;
                sgk.try_derive_item_key(cipher_id, epoch).ok_or_else(|| {
                    BaluardError::from(VaultError::CrossEpoch {
                        envelope_epoch: epoch,
                        held_epoch: sgk.epoch(),
                    })
                })
            }
        }
    }

    /// Decrypt a cipher file at its on-disk location (domain-aware).
    pub(crate) fn try_decrypt_cipher_at(
        &self,
        unlocked: &UnlockedState,
        file_path: &Path,
        file: &crate::vault::cipher::CipherFile,
    ) -> Result<Cipher, BaluardError> {
        let envelope = crate::vault::envelope::deserialize(&file.envelope_bytes)?;
        let item_key =
            self.resolve_item_key(unlocked, file_path, file.id, envelope.header.key_epoch)?;
        crate::vault::cipher::decrypt_cipher(self.0.vault_id, file.id, file, &item_key)
    }

    /// Refuse to replace an item whose stored schema this build cannot
    /// fully model: a typed re-encrypt would silently strip the newer
    /// build's fields. Read-only display stays allowed (decrypt_cipher
    /// keeps parsing known fields). Rotation callers route this error into
    /// the bytes-level rewrap instead of aborting.
    pub(crate) fn ensure_item_schema_writable(
        &self,
        unlocked: &UnlockedState,
        file_path: &Path,
        file: &cipher::CipherFile,
    ) -> Result<(), BaluardError> {
        let envelope = crate::vault::envelope::deserialize(&file.envelope_bytes)?;
        let item_key =
            self.resolve_item_key(unlocked, file_path, file.id, envelope.header.key_epoch)?;
        cipher::ensure_schema_writable_raw(self.0.vault_id, file.id, file, &item_key)
    }

    /// Rewrap an entry whose ciphertext decrypts but whose kind this build
    /// cannot model (a newer client wrote it). Rotation must still move the
    /// bytes to the new epoch: a revoked device keeps the old keys, so any
    /// entry left behind stays readable by the adversary the rotation
    /// evicts. Stages the entry and every on-disk attachment for the
    /// caller's atomic rename pass; the attachment listing lives inside the
    /// unparsed cipher JSON, so it is enumerated from the entry directory.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn rewrap_unknown_kind_cipher(
        &self,
        file_path: &Path,
        file: &crate::vault::cipher::CipherFile,
        old_item_key: &crate::keys::hierarchy::ItemKey,
        new_item_key: &crate::keys::hierarchy::ItemKey,
        new_epoch: u64,
        staged_renames: &mut Vec<(PathBuf, PathBuf)>,
    ) -> Result<(), BaluardError> {
        let envelope = crate::vault::envelope::deserialize(&file.envelope_bytes)?;
        let old_seq = envelope.header.update_seq;
        let source_tier = envelope.header.tier;

        // Stage locally and hand over only on success: a mid-rewrap failure
        // (corrupt attachment, full disk) must leave nothing for the
        // caller's rename pass to commit, or the entry would land at the
        // new epoch while the log claims it stayed at the old one.
        let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
        // Local staging hands over only on full success; on any failure the
        // staged tmp files are deleted, so no half-sealed .enc.tmp survives
        // for the next commit to sweep up.
        let result = (|| -> Result<(), BaluardError> {
            let json = crate::vault::cipher::decrypt_cipher_raw(
                self.0.vault_id,
                file.id,
                file,
                old_item_key,
            )?;
            let new_file = crate::vault::cipher::encrypt_cipher_raw(
                self.0.vault_id,
                file.id,
                &json,
                new_item_key,
                new_epoch,
                old_seq,
                source_tier,
            )?;
            let tmp_path = file_path.with_extension("enc.tmp");
            std::fs::write(&tmp_path, &new_file.envelope_bytes)?;
            staged.push((tmp_path, file_path.to_path_buf()));

            // Attachment blobs always live under the vault-root entries/
            // directory, keyed by cipher id, wherever the cipher FILE sits
            // (ciphers/<id>.enc flat, collections/<dir>/<id>.enc, trash/).
            let attach_dir = self
                .0
                .path
                .join("entries")
                .join(file.id.to_string())
                .join("attachments");
            let Ok(entries) = std::fs::read_dir(&attach_dir) else {
                return Ok(());
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".enc")) else {
                    continue;
                };
                let Ok(attach_uuid) = stem.parse::<Uuid>() else {
                    continue;
                };
                let attach_path = entry.path();
                let enc_blob = std::fs::read(&attach_path)?;
                let mut plaintext = crate::vault::attachment::decrypt_attachment(
                    self.0.vault_id,
                    file.id,
                    attach_uuid,
                    old_item_key.as_bytes(),
                    &enc_blob,
                )?;
                let env_version = self.0.write_envelope_version();
                let new_enc = crate::vault::attachment::encrypt_attachment_with_version(
                    env_version,
                    self.0.vault_id,
                    file.id,
                    attach_uuid,
                    new_item_key.as_bytes(),
                    &plaintext,
                    new_epoch,
                    old_seq,
                )?;
                plaintext.zeroize();
                let attach_tmp = attach_path.with_extension("enc.tmp");
                std::fs::write(&attach_tmp, &new_enc)?;
                staged.push((attach_tmp, attach_path));
            }
            Ok(())
        })();
        if result.is_ok() {
            staged_renames.append(&mut staged);
        } else {
            Self::discard_staged(&staged);
        }
        result
    }

    /// Remove the staged tmp files of a failed rewrap. The rotation
    /// continues past a skipped entry, so nothing else sweeps these.
    pub(crate) fn discard_staged(staged: &[(PathBuf, PathBuf)]) {
        for (tmp, _) in staged {
            let _ = std::fs::remove_file(tmp);
        }
    }

    /// Item key for a cipher wherever it lives (flat or collection)
    /// without requiring an SGK-holding device. Collection
    /// residents resolve through their collection key, so members
    /// without an SGK can encrypt attachments against them.
    pub fn resolve_cipher_item_key(
        &self,
        cipher_id: Uuid,
        key_epoch: u64,
    ) -> Result<ItemKey, BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let path = self.cipher_file_path(cipher_id).ok_or_else(|| {
            BaluardError::from(VaultError::InvalidOperation(
                "That entry's file could not be located.".into(),
            ))
        })?;
        self.resolve_item_key(unlocked, &path, cipher_id, key_epoch)
    }

    /// Derive item key for a cipher (requires unlocked vault).
    pub fn derive_item_key(
        &self,
        cipher_id: Uuid,
        key_epoch: u64,
    ) -> crate::keys::hierarchy::ItemKey {
        let sgk = match &self.0.state {
            VaultState::Unlocked(u) => u.space_group_key.as_ref().expect(
                "derive_item_key requires a managing device (team members use collection keys)",
            ),
            VaultState::Locked => panic!("derive_item_key called on locked vault"),
        };
        // Routed through the checked derive so a genuine held-epoch mismatch
        // (encrypt/re-encrypt path with the wrong key_epoch) panics with a
        // typed message instead of silently deriving the wrong key. Callers
        // on the encrypt path always pass the held current_epoch, so a
        // mismatch here is an invariant violation, not user data.
        Self::derive_item_key_from_sgk(sgk, cipher_id, key_epoch)
            .expect("derive_item_key: key_epoch does not match held SpaceGroupKey epoch")
    }

    /// The currently-held epoch (the RootKey/SGK this device has in memory).
    /// None when locked. Used by Phase 2b conflict merge to stamp re-encrypted
    /// merged ciphers with the merging device's actual current epoch (per the
    /// design review: an envelope's epoch must match held key material).
    /// Get a cipher (decrypts if unlocked, returns metadata only if locked).
    /// Looks up in both active ciphers and trash.
    pub fn get_cipher(&self, cipher_id: Uuid) -> Result<CipherRead, BaluardError> {
        let file_path = if let Some(p) = self.cipher_file_path(cipher_id) {
            p
        } else if let Some(p) = self.trash_file_path(cipher_id) {
            p
        } else {
            return Err(VaultError::CipherNotFound(cipher_id.to_string()).into());
        };

        let envelope_bytes = std::fs::read(&file_path)?;
        let file = crate::vault::cipher::CipherFile {
            id: cipher_id,
            envelope_bytes,
        };

        match &self.0.state {
            VaultState::Unlocked(unlocked) => {
                let cipher = self.try_decrypt_cipher_at(unlocked, &file_path, &file)?;
                Ok(CipherRead::Decrypted(Box::new(cipher)))
            }
            VaultState::Locked => {
                let envelope = crate::vault::envelope::deserialize(&file.envelope_bytes)?;
                Ok(CipherRead::Locked(LockedCipherInfo {
                    id: cipher_id,
                    key_epoch: envelope.header.key_epoch,
                    update_seq: envelope.header.update_seq,
                    tier: envelope.header.tier,
                    ciphertext_len: envelope.ciphertext.len(),
                }))
            }
        }
    }

    /// Plaintext of one attachment. Offline paths (backup extract) use
    /// this instead of reimplementing the domain-aware item-key resolution.
    /// Torn root rotations can leave a blob on either the old or the new
    /// key, so both the cipher's and the blob's own header epoch are tried.
    pub fn read_attachment_plaintext(
        &self,
        cipher_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => {
                return Err(VaultError::InvalidOperation(
                    "unlock the vault before reading attachments".into(),
                )
                .into());
            }
        };
        let cipher_path = self
            .cipher_file_path(cipher_id)
            .or_else(|| self.trash_file_path(cipher_id))
            .ok_or_else(|| BaluardError::from(VaultError::CipherNotFound(cipher_id.to_string())))?;
        let cipher_bytes = std::fs::read(&cipher_path)?;
        let cipher_epoch = crate::vault::envelope::deserialize(&cipher_bytes)?
            .header
            .key_epoch;
        let blob_path = self
            .0
            .path
            .join("entries")
            .join(cipher_id.to_string())
            .join("attachments")
            .join(format!("{attachment_id}.enc"));
        let enc_blob = std::fs::read(&blob_path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => VaultError::Corrupt(format!(
                "attachment blob not found: {cipher_id}/{attachment_id}"
            )),
            _ => VaultError::Metadata(format!("reading attachment blob: {e}")),
        })?;
        let blob_epoch = crate::vault::envelope::deserialize(&enc_blob)?
            .header
            .key_epoch;
        let mut last_err: Option<BaluardError> = None;
        for epoch in [cipher_epoch, blob_epoch] {
            let Ok(item_key) = self.resolve_item_key(unlocked, &cipher_path, cipher_id, epoch)
            else {
                continue;
            };
            match crate::vault::attachment::decrypt_attachment(
                self.0.vault_id,
                cipher_id,
                attachment_id,
                item_key.as_bytes(),
                &enc_blob,
            ) {
                Ok(plain) => return Ok(plain),
                Err(e) => last_err = Some(e.into()),
            }
        }
        Err(last_err.unwrap_or_else(|| {
            BaluardError::from(VaultError::Corrupt(
                "no usable item key epoch for attachment".into(),
            ))
        }))
    }

    /// Verify a master password against the KEK canary without changing
    /// session state. `Ok(false)` means this vault copy carries no canary
    /// to verify against (no member unlock file and no vault-level canary);
    /// `Err` means the password is wrong.
    /// Schema probe for raw envelope bytes (git blob sides of a conflict):
    /// same epoch/key resolution as [`decrypt_cipher_bytes`], but returns
    /// the stored item schema instead of a typed cipher, without the typed
    /// parse that drops unknown-to-this-build fields.
    pub fn stored_item_schema_bytes(
        &self,
        cipher_id: Uuid,
        envelope_bytes: &[u8],
    ) -> Result<u32, BaluardError> {
        let envelope = crate::vault::envelope::deserialize(envelope_bytes)?;
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => {
                return Err(VaultError::Corrupt(
                    "stored_item_schema_bytes called on locked vault".into(),
                )
                .into());
            }
        };
        let file = crate::vault::cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: envelope_bytes.to_vec(),
        };
        let item_key = match self.cipher_file_path(cipher_id) {
            Some(path) => {
                self.resolve_item_key(unlocked, &path, cipher_id, envelope.header.key_epoch)?
            }
            None => {
                let sgk = unlocked.sgk()?;
                sgk.try_derive_item_key(cipher_id, envelope.header.key_epoch)
                    .ok_or_else(|| {
                        BaluardError::Vault(VaultError::Corrupt(
                            "no item key for cipher epoch".into(),
                        ))
                    })?
            }
        };
        let json =
            crate::vault::cipher::decrypt_cipher_raw(self.0.vault_id, cipher_id, &file, &item_key)?;
        crate::vault::cipher::stored_item_schema(&json)
    }

    /// Decrypt a cipher from raw envelope bytes (e.g. read from a specific git
    /// commit via `SyncEngine::read_blob_from_commit`), rather than from the
    /// working tree. Used by Phase 2b field-level conflict merge to decrypt
    /// the base / local / remote versions of a conflicting cipher.
    ///
    /// The `key_epoch` is read from the envelope header (NOT supplied by the
    /// caller); the item key is derived for that epoch via
    /// [`derive_item_key`]. If the vault's held SpaceGroupKey cannot reach the
    /// envelope's epoch (cross-rotation: remote pre-rotation with destroyed
    /// old RootKey, or local behind post-rotation), decryption fails cleanly —
    /// callers MUST treat this as "cannot merge this side," not retry.
    ///
    /// AAD is recomputed from the envelope's own header fields (same invariant
    /// as `get_cipher`), so a blob swapped from a different cipher_id or vault
    /// fails closed.
    pub fn decrypt_cipher_bytes(
        &self,
        cipher_id: Uuid,
        envelope_bytes: &[u8],
    ) -> Result<crate::types::Cipher, BaluardError> {
        let envelope = crate::vault::envelope::deserialize(envelope_bytes)?;
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => {
                return Err(VaultError::Corrupt(
                    "decrypt_cipher_bytes called on locked vault".into(),
                )
                .into());
            }
        };
        let file = crate::vault::cipher::CipherFile {
            id: cipher_id,
            envelope_bytes: envelope_bytes.to_vec(),
        };
        // S3-7c: when the cipher exists locally, its key domain follows the
        // on-disk location (collection ciphers are CK-keyed). A cipher with
        // no local file is treated flat — conflict resolution only runs for
        // ciphers that exist locally, and a new remote cipher lands on disk
        // before any merge decision.
        let item_key = match self.cipher_file_path(cipher_id) {
            Some(path) => {
                self.resolve_item_key(unlocked, &path, cipher_id, envelope.header.key_epoch)?
            }
            None => {
                // Cross-epoch safe path: the envelope may be at a foreign
                // epoch. try_derive_item_key returns None on epoch mismatch
                // instead of panicking; map None to a clean Err the caller
                // reports as `cross_epoch`.
                let sgk = unlocked.sgk()?;
                sgk.try_derive_item_key(cipher_id, envelope.header.key_epoch)
                    .ok_or_else(|| {
                        BaluardError::from(VaultError::Corrupt(format!(
                            "cross-epoch decrypt: envelope epoch {} != held SGK epoch {}",
                            envelope.header.key_epoch,
                            sgk.epoch()
                        )))
                    })?
            }
        };
        crate::vault::cipher::decrypt_cipher(self.0.vault_id, cipher_id, &file, &item_key)
    }

    /// Delete a cipher by ID. By default, moves it to trash.
    /// If it is already in trash, deletes it permanently.
    pub fn delete_cipher(&self, cipher_id: Uuid) -> Result<(), BaluardError> {
        self.delete_cipher_inner(cipher_id, true)
    }

    /// rebuild=false defers the per-delete index rescan to the caller
    /// (an N-entry empty loop is O(N) instead of O(N²); same trade
    /// add_cipher_batch makes for imports).
    pub(crate) fn delete_cipher_inner(
        &self,
        cipher_id: Uuid,
        rebuild: bool,
    ) -> Result<(), BaluardError> {
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        // Legacy (pre-S1a) personal vaults carry no member directory: the
        // founding device is the admin by construction (same rule
        // assert_collection_write applies). Without this fallback every
        // flat delete on such a vault refuses.
        let legacy_founder = !self.0.path.join("meta/members").is_dir();

        // S3-7c: trash preserves the origin layout, so restore is always
        // same-domain (a collection cipher stays CK-keyed inside
        // trash/<dir>/; a personal cipher stays SGK-keyed at trash/ root).
        if let Some(active_path) = self.cipher_file_path(cipher_id) {
            // Review F6: personal-flat ciphers are the admin surface — a
            // member cannot trash what it cannot read (and trashing needs
            // no crypto, so the role gate is the only fence).
            let is_admin = matches!(
                crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
                Some(crate::vault::members::MemberRole::Owner)
                    | Some(crate::vault::members::MemberRole::Admin)
            );
            match self.cipher_domain(&active_path) {
                CipherDomain::Collection(dir) => {
                    let Some(cid) = self.collection_id_for_dir(&dir) else {
                        return Err(BaluardError::from(VaultError::InvalidOperation(
                            "That entry's collection no longer exists.".into(),
                        )));
                    };
                    // §6.5 trash_policy: a Space can restrict trashing to
                    // admins. Default keeps write-scope trashing.
                    if self.0.get_settings()?.trash_policy
                        == crate::vault::manifest::TrashPolicy::AdminsOnly
                        && !is_admin
                    {
                        return Err(BaluardError::from(VaultError::InvalidOperation(
                            "Trashing is limited to admins in this space.".into(),
                        )));
                    }
                    self.0.spaces().assert_collection_write(&cid)?;
                }
                CipherDomain::Flat if !is_admin && !legacy_founder => {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "this operation requires a managing device (team members hold no group key)"
                            .into(),
                    )));
                }
                _ => {}
            }
            let mut trash_rel = std::path::PathBuf::from("trash");
            // Only collection-scoped ciphers keep a subdirectory; flat
            // ciphers trash at the root (trash/<id>.enc).
            if let CipherDomain::Collection(dir) | CipherDomain::TrashCollection(dir) =
                self.cipher_domain(&active_path)
            {
                trash_rel.push(dir);
            }
            trash_rel.push(format!("{cipher_id}.enc"));
            let trash_path = self.0.path.join(trash_rel);
            if let Some(parent) = trash_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let envelope_bytes = std::fs::read(&active_path)?;
            super::write_vault_file(&trash_path, &envelope_bytes)?;
            std::fs::remove_file(&active_path)?;
            self.0.remove_integrity(&cipher_id.to_string());
            if rebuild {
                self.rebuild_index()?;
            }
            Ok(())
        } else if let Some(trash_path) = self.trash_file_path(cipher_id) {
            // §4.4 "restore/purge admin": permanent deletion of a trashed
            // entry is admin-surface — collection trash and flat trash
            // alike. A member purging flat trash would also wedge its own
            // sync (flat_admin_only refuses the commit at every peer).
            let is_admin = matches!(
                crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
                Some(crate::vault::members::MemberRole::Owner)
                    | Some(crate::vault::members::MemberRole::Admin)
            );
            match self.cipher_domain(&trash_path) {
                CipherDomain::TrashCollection(dir) => {
                    if self.collection_id_for_dir(&dir).is_none() {
                        return Err(BaluardError::from(VaultError::InvalidOperation(
                            "That entry's collection no longer exists.".into(),
                        )));
                    }
                    if !is_admin {
                        return Err(BaluardError::from(VaultError::InvalidOperation(
                            "Purging entries is limited to admins in this space.".into(),
                        )));
                    }
                }
                CipherDomain::TrashFlat if !is_admin && !legacy_founder => {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "this operation requires a managing device (team members hold no group key)"
                            .into(),
                    )));
                }
                _ => {}
            }
            std::fs::remove_file(&trash_path)?;
            self.0.remove_integrity(&cipher_id.to_string());
            // The envelope is gone; its attachment blobs (decryption
            // keyed to this cipher) would otherwise linger forever as
            // unpurgeable orphans.
            let attach_dir = self.0.path.join("entries").join(cipher_id.to_string());
            if attach_dir.is_dir() {
                std::fs::remove_dir_all(&attach_dir)?;
            }
            if rebuild {
                self.rebuild_index()?;
            }
            Ok(())
        } else {
            Err(VaultError::CipherNotFound(cipher_id.to_string()).into())
        }
    }

    /// Local write-scope gate for one collection: admins (and legacy
    /// vaults without a member directory) pass; everyone else needs a
    /// live write-or-manage grant. Mirrors the assign gate so a refused
    /// move can never mint an unpushable commit.
    /// List deleted cipher IDs in trash.
    pub fn list_trash_ids(&self) -> Result<Vec<Uuid>, BaluardError> {
        Ok(self
            .list_trash_entries()?
            .into_iter()
            .map(|(id, _)| id)
            .collect())
    }

    /// Trash rows with their origin collection, when the entry was
    /// trashed from a collection directory (§4.8-5). A row sitting
    /// under an unknown or vanished subdirectory maps to None; permanent
    /// purge still cleans it up.
    pub fn list_trash_entries(&self) -> Result<Vec<(Uuid, Option<Uuid>)>, BaluardError> {
        let trash_dir = self.0.path.join("trash");
        if !trash_dir.exists() {
            return Ok(Vec::new());
        }
        let dirs = crate::vault::collections::load_dir_map(&self.0.path);

        let mut rows = Vec::new();
        let mut seen = std::collections::HashSet::new();

        // Flat files first: matches trash_file_path resolution priority.
        for entry in std::fs::read_dir(&trash_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                let name = entry.file_name().to_string_lossy().to_string();
                if let Some(id_str) = name.strip_suffix(".enc")
                    && let Ok(id) = Uuid::parse_str(id_str)
                    && seen.insert(id)
                {
                    rows.push((id, None));
                }
            }
        }

        for entry in std::fs::read_dir(&trash_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                // S3-7c: collection ciphers trash into trash/<dir>/.
                let dir_name = entry.file_name().to_string_lossy().to_string();
                let cid = dirs
                    .iter()
                    .find(|(name, _)| *name == dir_name)
                    .map(|(_, id)| *id);
                for inner in std::fs::read_dir(&path)?.flatten() {
                    if let Some(id_str) = inner.file_name().to_string_lossy().strip_suffix(".enc")
                        && let Ok(id) = Uuid::parse_str(id_str)
                    {
                        // Review F10: the same uuid can sit at both
                        // trash shapes; keep the list deduplicated.
                        if seen.insert(id) {
                            rows.push((id, cid));
                        }
                    }
                }
            }
        }
        Ok(rows)
    }

    /// Restore a deleted cipher from trash back to active. S3-7c: trash
    /// preserves the origin layout, so restore is always same-domain —
    /// the bytes move back unchanged (a collection cipher returns to its
    /// collection dir, a personal cipher to the flat path). Collection
    /// restores need write scope (the path IS the membership).
    pub fn restore_cipher(&self, cipher_id: Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        let trash_path = self
            .trash_file_path(cipher_id)
            .ok_or_else(|| BaluardError::from(VaultError::CipherNotFound(cipher_id.to_string())))?;

        let rel = trash_path
            .strip_prefix(&self.0.path)
            .unwrap_or(&trash_path)
            .to_path_buf();
        let mut active_rel = std::path::PathBuf::from("ciphers");
        if let Some(parent_name) = rel.parent().and_then(|p| p.file_name()) {
            let parent_str = parent_name.to_string_lossy().to_string();
            if parent_str != "trash" {
                active_rel.push(&parent_str);
                let Some(_cid) = self.collection_id_for_dir(&parent_str) else {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "That entry's collection no longer exists.".into(),
                    )));
                };
                // §6.5 restore_policy: restoring is admin-only in v1 (the
                // §6.5 table lists no member-facing value; purge is admin
                // by the §4.4 row). A future write-scope variant must add
                // its arm here — the match stays exhaustive on purpose.
                match self.0.get_settings()?.restore_policy {
                    crate::vault::manifest::RestorePolicy::AdminsOnly => {
                        let is_admin = matches!(
                            crate::vault::members::member_role_for_device(
                                &self.0.path,
                                self.0.device_id
                            ),
                            Some(crate::vault::members::MemberRole::Owner)
                                | Some(crate::vault::members::MemberRole::Admin)
                        );
                        if !is_admin {
                            return Err(BaluardError::from(VaultError::InvalidOperation(
                                "Restoring is limited to admins in this space.".into(),
                            )));
                        }
                    }
                }
            } else if self.0.path.join("meta/members").is_dir() {
                // Review F6: flat trash restores are admin-surface on shared spaces.
                let is_admin = matches!(
                    crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
                    Some(crate::vault::members::MemberRole::Owner)
                        | Some(crate::vault::members::MemberRole::Admin)
                );
                if !is_admin {
                    return Err(BaluardError::from(VaultError::InvalidOperation(
                        "this operation requires a managing device (team members hold no group key)"
                            .into(),
                    )));
                }
            }
        }
        active_rel.push(format!("{cipher_id}.enc"));
        let active_path = self.0.path.join(active_rel);
        if let Some(parent) = active_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let envelope_bytes = std::fs::read(&trash_path)?;
        super::write_vault_file(&active_path, &envelope_bytes)?;
        std::fs::remove_file(&trash_path)?;
        self.rebuild_index()?;
        Ok(())
    }

    /// Purge deleted entries from trash that were deleted more than `days` ago.
    pub fn purge_old_trash(&self, days: u32) -> Result<usize, BaluardError> {
        let limit =
            std::time::SystemTime::now() - std::time::Duration::from_secs(days as u64 * 86400);
        self.purge_trash_impl(Some(limit))
    }

    /// Permanent purge. `None` cutoff = everything, ignoring mtimes —
    /// [Self::empty_entries] must not let a future-dated trash file
    /// survive the wipe. Checkpoints ride along with each purged
    /// envelope: a purged object keeps its checkpoint out of the
    /// manifest, or every future open reports a permanent rollback
    /// warning (the sync layer admits the drop because the object is
    /// gone).
    fn purge_trash_impl(
        &self,
        cutoff: Option<std::time::SystemTime>,
    ) -> Result<usize, BaluardError> {
        // §4.4 "restore/purge admin": time-based purge is admin-surface on
        // team vaults. The daemon's best-effort unlock-time call swallows
        // the member refusal, so member devices simply no-op.
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        if self.0.path.join("meta/members").is_dir() {
            let is_admin = matches!(
                crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
                Some(crate::vault::members::MemberRole::Owner)
                    | Some(crate::vault::members::MemberRole::Admin)
            );
            if !is_admin {
                return Err(BaluardError::from(VaultError::InvalidOperation(
                    "Purging entries is limited to admins in this space.".into(),
                )));
            }
        }
        let trash_dir = self.0.path.join("trash");
        if !trash_dir.exists() {
            return Ok(0);
        }

        let mut count = 0;

        for entry in std::fs::read_dir(&trash_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                // S3-7c: collection trash subdirs — recurse one level.
                for inner in std::fs::read_dir(&path)?.flatten() {
                    let ipath = inner.path();
                    let due = match cutoff {
                        Some(limit) => std::fs::metadata(&ipath)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(|modified| modified < limit)
                            .unwrap_or(false),
                        None => true,
                    };
                    if due {
                        let purged_id = cipher_id_of_envelope(&ipath);
                        if let Some(id) = purged_id {
                            let attach_dir = self.0.path.join("entries").join(id.to_string());
                            if attach_dir.is_dir() {
                                std::fs::remove_dir_all(&attach_dir)?;
                            }
                        }
                        std::fs::remove_file(&ipath)?;
                        if let Some(id) = purged_id {
                            self.0.remove_integrity(&id.to_string());
                        }
                        count += 1;
                    }
                }
                continue;
            }
            let due = match cutoff {
                Some(limit) => std::fs::metadata(&path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(|modified| modified < limit)
                    .unwrap_or(false),
                None => true,
            };
            if due {
                let purged_id = cipher_id_of_envelope(&path);
                if let Some(id) = purged_id {
                    let attach_dir = self.0.path.join("entries").join(id.to_string());
                    if attach_dir.is_dir() {
                        std::fs::remove_dir_all(&attach_dir)?;
                    }
                }
                std::fs::remove_file(&path)?;
                if let Some(id) = purged_id {
                    self.0.remove_integrity(&id.to_string());
                }
                count += 1;
            }
        }
        Ok(count)
    }

    /// Personal-vault fresh start: permanently remove every entry (live,
    /// archived, trashed) plus folders and the tag store. Semantic meta
    /// (settings, devices, collections, members, KDF, canaries) survives;
    /// caches (index, integrity) update as usual. Refuses flipped (team)
    /// spaces — entry-level delete is the space surface.
    pub fn empty_entries(&self) -> Result<EmptyReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt("vault is rotating, writes blocked".into()).into());
        }
        if crate::vault::space_meta::shape_flipped(&self.0.path) {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "empty is limited to personal vaults; use entry-level delete on a space".into(),
            )));
        }

        // Enumerate first, mutate second: a failure mid-loop cannot
        // leave a half-counted report.
        let live_ids = self.list_cipher_ids()?;
        let trash_ids = self.list_trash_ids()?;
        let folders = self.list_folders()?;
        let tags = self.list_tags()?;

        for id in &live_ids {
            self.delete_cipher_inner(*id, false)?;
        }
        // No mtime cutoff: a future-dated trash file must not survive the
        // wipe. Then prove emptiness — the report is a promise.
        self.purge_trash_impl(None)?;
        if !self.list_cipher_ids()?.is_empty() || !self.list_trash_ids()?.is_empty() {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "some entries could not be purged; re-run the empty".into(),
            )));
        }
        self.save_folders(&[])?;
        self.save_tags_enc(&crate::vault::manifest::TagIndex {
            tags: vec![],
            updated_at: 0,
        })?;
        self.rebuild_index()?;

        Ok(EmptyReport {
            entries: live_ids.len() + trash_ids.len(),
            folders: folders.len(),
            tags: tags.len(),
        })
    }

    /// List archived cipher metadata (ciphers with `archived: true`).
    pub fn list_archived_meta(&self) -> Result<Vec<crate::types::CipherMeta>, BaluardError> {
        Ok(self
            .list_cipher_meta_full()?
            .into_iter()
            .filter(|m| m.archived)
            .collect())
    }

    // ── Tag operations ──

    /// Validate a single tag name: trim, reject empty/whitespace, max 64 chars, lowercase.
    pub fn validate_tag(name: &str) -> Result<String, BaluardError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(
                VaultError::Metadata("tag name cannot be empty or whitespace".into()).into(),
            );
        }
        if trimmed.chars().count() > 64 {
            return Err(VaultError::Metadata("tag name exceeds 64 characters".into()).into());
        }
        Ok(trimmed.to_lowercase())
    }

    /// Validate a slice of tags: each validated, case-insensitive dedup, max 20.
    pub fn validate_tags(tags: &[String]) -> Result<Vec<String>, BaluardError> {
        let mut validated = Vec::with_capacity(tags.len());
        let mut seen = std::collections::HashSet::new();
        for tag in tags {
            let normalized = Self::validate_tag(tag)?;
            if seen.insert(normalized.clone()) {
                validated.push(normalized);
            }
        }
        if validated.len() > 20 {
            return Err(VaultError::Metadata("cipher cannot have more than 20 tags".into()).into());
        }
        Ok(validated)
    }

    /// List all tags. P5b per-fact layout: one encrypted file per tag
    /// (`meta/tags/<sha256(name) prefix>.enc`, name stored inside — the
    /// filename is a digest, never user-controlled text). Falls back to the
    /// legacy single-envelope `meta/tags.enc`, then plaintext
    /// `tag_index.json`.
    pub fn list_tags(&self) -> Result<Vec<String>, BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_tags_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("tags key derivation: {e}")))?;

        // Per-fact layout. Foreign entries (temp files, dotfiles, junk) are
        // skipped; reads NEVER delete anything — legacy migration happens on
        // write only. An empty/invalid per-fact dir falls through to the
        // legacy file rather than wiping it.
        let dir = self.0.path.join("meta/tags");
        if dir.exists() {
            let mut tags = Vec::new();
            let mut saw_valid_file = false;
            for entry in std::fs::read_dir(&dir)
                .map_err(|e| VaultError::Metadata(format!("tags listing: {e}")))?
            {
                let entry = entry.map_err(|e| VaultError::Metadata(format!("tags read: {e}")))?;
                let path = entry.path();
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with('.') || !entry.file_type().map(|t| t.is_file()).unwrap_or(false)
                {
                    continue;
                }
                if path.extension().map(|e| e != "enc").unwrap_or(true) {
                    continue;
                }
                // Filenames are "<32-hex>.enc" (sha256(name) prefix).
                let stem_ok = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .map(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .unwrap_or(false);
                if !stem_ok {
                    continue;
                }
                saw_valid_file = true;
                let data = std::fs::read(&path)?;
                let envelope = crate::vault::envelope::deserialize(&data)?;
                let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
                let name: String = serde_json::from_slice(&decrypted)
                    .map_err(|e| VaultError::Metadata(format!("tag decrypt parse: {e}")))?;
                tags.push(name);
            }
            if saw_valid_file {
                tags.sort();
                tags.dedup();
                return Ok(tags);
            }
            // Zero valid files → treat as no per-fact layout; legacy below.
        }

        // Legacy single-envelope fallback.
        let enc_path = self.0.path.join("meta/tags.enc");
        if enc_path.exists() {
            let data = std::fs::read(&enc_path)?;
            let envelope = crate::vault::envelope::deserialize(&data)?;
            let decrypted = crate::crypto::aead::decrypt(&key, &envelope)?;
            let index: crate::vault::manifest::TagIndex = serde_json::from_slice(&decrypted)
                .map_err(|e| VaultError::Metadata(format!("tags decrypt parse: {e}")))?;
            // Cleanup stale plaintext if encrypted version decrypts cleanly
            let _ = std::fs::remove_file(self.0.path.join("meta/tag_index.json"));
            return Ok(index.tags);
        }
        // Legacy fallback: plaintext tag_index.json
        let json_path = self.0.path.join("meta/tag_index.json");
        if json_path.exists() {
            let data = std::fs::read_to_string(&json_path)?;
            let index: crate::vault::manifest::TagIndex = serde_json::from_str(&data)
                .map_err(|e| VaultError::Metadata(format!("tag index deserialization: {e}")))?;
            return Ok(index.tags);
        }
        Ok(vec![])
    }

    /// Rebuild tag index from all decrypted cipher metas (encrypted).
    pub fn rebuild_tag_index(&self) -> Result<(), BaluardError> {
        let metas = self.list_cipher_meta_full()?;
        let mut tag_set = std::collections::HashSet::new();
        for meta in &metas {
            for tag in &meta.tags {
                tag_set.insert(tag.clone());
            }
        }
        let mut tags: Vec<String> = tag_set.into_iter().collect();
        tags.sort();

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let index = crate::vault::manifest::TagIndex {
            tags,
            updated_at: now,
        };

        self.save_tags_enc(&index)?;
        Ok(())
    }

    /// Save tag index (P5b per-fact layout: one encrypted file per tag,
    /// filename = sha256(name) prefix — never user-controlled text; the name
    /// is stored inside). Skip-if-unchanged kills the rewrite churn; removed
    /// tags are pruned. Legacy single-envelope and plaintext files are
    /// removed once per-fact files exist.
    pub(crate) fn save_tags_enc(
        &self,
        index: &crate::vault::manifest::TagIndex,
    ) -> Result<(), BaluardError> {
        use sha2::{Digest, Sha256};
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        let key = hkdf_derive::derive_tags_key(&unlocked.meta_ikm())
            .map_err(|e| VaultError::Metadata(format!("tags key derivation: {e}")))?;
        let dir = self.0.path.join("meta/tags");
        std::fs::create_dir_all(&dir)?;

        let mut keep: std::collections::HashSet<String> = std::collections::HashSet::new();
        for tag in &index.tags {
            let digest = Sha256::digest(tag.as_bytes());
            let file_name = format!("{}.enc", hex::encode(&digest[..16]));
            keep.insert(file_name.clone());
            let path = dir.join(&file_name);
            let json = serde_json::to_vec(tag)
                .map_err(|e| VaultError::Metadata(format!("tag serialization: {e}")))?;
            let changed = match std::fs::read(&path) {
                Ok(bytes) => match crate::vault::envelope::deserialize(&bytes)
                    .map_err(BaluardError::from)
                    .and_then(|envelope| {
                        crate::crypto::aead::decrypt(&key, &envelope).map_err(BaluardError::from)
                    }) {
                    Ok(existing) => existing.as_slice() != json.as_slice(),
                    Err(_) => true,
                },
                Err(_) => true,
            };
            if changed {
                self.0
                    .encrypt_and_write_meta(&key, &json, &path, unlocked.current_epoch)?;
            }
        }

        // Prune tags removed since the last save.
        for entry in std::fs::read_dir(&dir)
            .map_err(|e| VaultError::Metadata(format!("tags prune listing: {e}")))?
        {
            let entry = entry.map_err(|e| VaultError::Metadata(format!("tags prune: {e}")))?;
            let name = entry.file_name();
            if !keep.contains(&name.to_string_lossy().to_string()) {
                let _ = std::fs::remove_file(entry.path());
            }
        }

        // Migration: per-fact dir is authoritative now.
        let _ = std::fs::remove_file(self.0.path.join("meta/tags.enc"));
        let _ = std::fs::remove_file(self.0.path.join("meta/tag_index.json"));
        Ok(())
    }

    /// Rebuild index.enc from active ciphers on disk.
    pub fn rebuild_index(&self) -> Result<(), BaluardError> {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };

        // Review F4: scan the SAME id set a member staleness guard would
        // compare against, so the rebuilt index matches on the next read.
        let ids = self.scannable_cipher_ids(unlocked)?;
        let dirs = crate::vault::collections::load_dir_map(&self.0.path);
        let mut metas = Vec::with_capacity(ids.len());
        let mut skipped: Vec<uuid::Uuid> = Vec::new();

        for id in ids {
            let Some(file_path) = self.cipher_file_path(id) else {
                // An id the dir map cannot place counts as unreadable: skipping it
                // silently would permanently diverge the index from disk.
                skipped.push(id);
                continue;
            };
            let file_dir = file_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(|n| n.to_string());
            let envelope_bytes = std::fs::read(&file_path)?;
            let file = cipher::CipherFile { id, envelope_bytes };

            let c = match self.try_decrypt_cipher_at(unlocked, &file_path, &file) {
                Ok(c) => c,
                Err(crate::error::BaluardError::Vault(crate::error::VaultError::CrossEpoch {
                    envelope_epoch,
                    held_epoch,
                })) => {
                    // Cipher at a key epoch the held RootKey/SGK cannot reach.
                    // Previously this was silently `continue`d, which made the
                    // entry vanish from vault.list with no signal. Surface it
                    // so the user knows a re-sync / device refresh is needed
                    // (B-2 fix). Still skip rather than fail the whole list —
                    // a vault with one stray remote blob should still render.
                    eprintln!(
                        "warning: cipher {id} at epoch {envelope_epoch} cannot be decrypted with held epoch {held_epoch}; skipping from index",
                    );
                    skipped.push(id);
                    continue;
                }
                Err(e) => {
                    // Genuine corrupt envelope / IO error: log and skip rather
                    // than abort the whole index (graceful degradation), but
                    // keep this path noisy so it does not hide silent loss.
                    eprintln!("warning: cipher {id} skipped during index build: {e}");
                    skipped.push(id);
                    continue;
                }
            };

            let username = match &c.kind {
                crate::types::CipherKind::Login(data) => data.username.clone(),
                _ => None,
            };
            let expires_at = match &c.kind {
                crate::types::CipherKind::SigningKey(data) => data.expires_at,
                _ => None,
            };

            metas.push(crate::types::CipherMeta {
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
                collection_id: dirs
                    .iter()
                    .find(|(name, _)| Some(name) == file_dir.as_ref())
                    .map(|(_, id)| *id),
                expires_at,
            });
        }

        let index_key = hkdf_derive::derive_index_key(&unlocked.meta_ikm())?;
        let index_dir = self.0.path.join("meta");
        std::fs::create_dir_all(&index_dir)?;
        // P5b: sharded write — deterministic shard boundaries, orphaned
        // higher shards pruned, single-shard vaults byte-compatible with the
        // legacy index.enc layout. `skipped` rides shard 0 so the reader's
        // staleness check can compare like-for-like counts.
        index::write_sharded(
            self.0.vault_id,
            &metas,
            &index_key,
            unlocked.current_epoch,
            &index_dir,
            &skipped,
        )?;

        Ok(())
    }
}
