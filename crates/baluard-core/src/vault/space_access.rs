//! Space access domain facade: collections, groups, members, RBAC, quorum,
//! access requests, space flip/meta, policies, and events.

use std::path::{Path, PathBuf};

use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use super::cipher;
use super::handle::{VaultHandle, VaultState, load_device_privkeys};
use crate::crypto::{hpke_wrap, signature};
use crate::error::{BaluardError, VaultError};
use crate::types::CipherInput;

/// Report from flipping a personal vault to team shape.
#[derive(Debug, Clone)]
pub struct SpaceFlipReport {
    /// True when the vault was already in team shape (idempotent call).
    pub already_flipped: bool,
    /// Tracked meta files re-sealed under the SMK derivation.
    pub files_reencrypted: usize,
    /// Member-device keywraps removed (the Root Key exit).
    pub keywraps_removed: usize,
}

/// Report from converting a personal vault to a Family Space.
#[derive(Debug, Clone)]
pub struct FamilyConvertReport {
    /// True when the vault was already a flipped Family Space.
    pub already_family: bool,
    /// The Shared collection id created or reused for the family.
    pub shared_collection_id: Uuid,
    /// Newly generated 24-word Space Recovery Kit phrase, if enabled now.
    pub kit_phrase: Option<String>,
}

/// Offboarding report for a batch member removal (S1a-6).
#[derive(Debug, Clone)]
pub struct MemberRemovalReport {
    pub removed_members: Vec<uuid::Uuid>,
    pub removed_devices: Vec<uuid::Uuid>,
    /// Root Key epoch after the offboarding rotation.
    pub new_epoch: u64,
    /// P8c: forge usernames that held transport seats on the removed
    /// rows. The daemon route strikes these BEFORE calling member_remove;
    /// anything still listed here that the route did not strike (a
    /// member added between the pre-flight and the rotation) is reported
    /// as `unstruck_seats` for the notices surface.
    pub transport_usernames: Vec<String>,
}

/// Signatures collected by a satisfied quorum gate, plus the ask
/// identity they signed — what a durable authorization record (the
/// ownership contest) must carry and re-verify at execution.
pub(crate) struct QuorumGrant {
    pub entries: Vec<crate::vault::approvals::ApprovalEntry>,
    pub params_digest: String,
    pub nonce: String,
    pub ask_initiated_at: u64,
}

#[derive(Clone, Copy)]
pub struct SpaceAccessView<'a>(pub(crate) &'a VaultHandle);

pub struct SpaceAccessMut<'a>(pub(crate) &'a mut VaultHandle);

impl<'a> SpaceAccessMut<'a> {
    pub fn as_view(&self) -> SpaceAccessView<'_> {
        SpaceAccessView(self.0)
    }

    /// Set or clear the guardian-controlled minor flag on a live member
    /// row. Family vaults only: the flag is a family concept. The
    /// record seals under a Root-Key-derived key, so flipped-vault
    /// members can neither read nor write it, and the sync policy
    /// table's Admin-only row keeps a minor from shipping changes to it.
    pub fn member_set_minor(&mut self, member_id: Uuid, minor: bool) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !crate::vault::space::is_family(&self.0.path) {
            return Err(VaultError::InvalidOperation(
                "the minor flag exists only on family vaults".into(),
            )
            .into());
        }
        self.as_view().assert_can_manage_members()?;
        let live = crate::vault::members::list_members(&self.0.path)?
            .into_iter()
            .find(|m| m.id == member_id)
            .ok_or_else(|| VaultError::InvalidOperation("that member row does not exist".into()))?;
        if live.reset.is_some() || live.removed.is_some() {
            return Err(VaultError::InvalidOperation("that member row is gone".into()).into());
        }
        // A guardian is never a minor: flagging an Owner or Admin row
        // would gate their own swap/claim rights while they hold the
        // keys. Clearing (minor = false) stays allowed for any row so
        // stale records can always be cleaned up.
        if minor
            && !matches!(
                live.role,
                crate::vault::members::MemberRole::Editor
                    | crate::vault::members::MemberRole::Viewer
            )
        {
            return Err(VaultError::InvalidOperation(
                "admins and owners cannot be flagged as minors".into(),
            )
            .into());
        }
        crate::vault::family::write_minor_record(
            &self.0.path,
            self.0.unlocked().root()?,
            &member_id,
            minor,
        )
    }

    /// Change a member's role (admin surface). The family-rules mirror
    /// of invites: no second Owner ever (ownership moves via transfer
    /// or claim), minors never hold admin rank, pair Spaces cap at
    /// editor/viewer, and admin rank demands the same verified contact
    /// the invite path demands. Key material follows the role: demotion
    /// strips the demoted member's Root-Key keywraps; promotion mints
    /// one per bound device (flipped vaults only — unflipped vaults
    /// keep the Root Key with every member, so there is nothing to
    /// move). Caller (runtime) owns the quorum gate.
    pub fn member_set_role(
        &mut self,
        member_id: Uuid,
        new_role: crate::vault::members::MemberRole,
    ) -> Result<serde_json::Value, BaluardError> {
        use crate::vault::members::MemberRole;
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let mut row = crate::vault::members::list_members(&self.0.path)?
            .into_iter()
            .find(|m| m.id == member_id)
            .ok_or_else(|| VaultError::InvalidOperation("that member row does not exist".into()))?;
        if row.reset.is_some() || row.removed.is_some() {
            return Err(VaultError::InvalidOperation("that member row is gone".into()).into());
        }
        if row.role == MemberRole::Owner {
            return Err(VaultError::InvalidOperation(
                "ownership moves via transfer or claim, not a role edit".into(),
            )
            .into());
        }
        if new_role == MemberRole::Owner {
            return Err(VaultError::InvalidOperation(
                "ownership cannot be assigned; use transfer or claim".into(),
            )
            .into());
        }
        if new_role == MemberRole::Admin {
            if crate::vault::family::minor_record_exists(&self.0.path, &member_id) {
                return Err(
                    VaultError::InvalidOperation("a minor cannot hold admin rank".into()).into(),
                );
            }
            if crate::vault::space::is_pair(&self.0.path) {
                return Err(VaultError::InvalidOperation(
                    "a two-person space shares as editor or viewer".into(),
                )
                .into());
            }
            // Same trust dial as invites: admin rank hands out the Root
            // Key (keywrap below), so the member needs a verified
            // contact binding their identity to their device.
            let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);
            if flipped {
                let Some(id_pub) = row.identity_signing_pubkey.as_deref() else {
                    return Err(VaultError::InvalidOperation(
                        "admin rank requires a verified contact for this member (exchange contact cards first)".into(),
                    )
                    .into());
                };
                let key = self.0.peers().contacts_key()?;
                if crate::vault::contacts::contact_trust(&self.0.path, &key, id_pub)
                    != Some(crate::vault::contacts::ContactTrust::Verified)
                {
                    return Err(VaultError::InvalidOperation(
                        "admin rank requires a verified contact for this member (run the Level 2 code check first)".into(),
                    )
                    .into());
                }
            }
        }
        let old_role = row.role;
        if old_role == new_role {
            return Ok(serde_json::json!({
                "changed": false,
                "member_id": member_id.to_string(),
                "role": new_role,
            }));
        }
        row.role = new_role;
        crate::vault::members::write_member(&self.0.path, &row)?;

        let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);
        let mut keywraps = 0usize;
        // Devices skipped during keywrap maintenance: a silent skip here
        // would strand an admin without a wrap (or leave a demoted
        // admin's wrap live) with nothing in the response to show for it.
        let mut skipped_devices = 0usize;
        if flipped {
            if matches!(old_role, MemberRole::Admin) {
                // device_maps_to_admin now reads Editor/Viewer for this
                // member's devices, so the wholesale strip removes
                // exactly their wraps and nothing else.
                keywraps = self.as_view().strip_member_keywraps();
                // BL0128: the demoted admin memorized the Root Key, so
                // stripping wraps is not enough — the root and SMK die
                // here exactly as in member_remove_with_reason. The
                // runtime route rotates the collections they could open
                // and re-issues the recovery kit.
                self.0.keys_mut().rotate_root_key_internal(&[])?;
                if crate::vault::space_meta::status(&self.0.path, self.0.unlocked().root()?)
                    .map(|s| s.prepared)
                    .unwrap_or(false)
                {
                    if let Some(old_smk) = self.0.unlocked().smk.clone() {
                        crate::vault::space_meta::write_smk_pending(&self.0.path, &old_smk)?;
                    }
                    let (_, new_smk) =
                        crate::vault::space_meta::rotate(&self.0.path, self.0.unlocked().root()?)?;
                    if self.0.reseal_meta_after_smk_rotate(new_smk) {
                        crate::vault::space_meta::clear_smk_pending(&self.0.path);
                    }
                }
            } else if new_role == MemberRole::Admin {
                let root = self.0.unlocked().root()?.clone();
                let recipient_keys: std::collections::HashMap<Uuid, ([u8; 32], Option<Vec<u8>>)> =
                    self.0
                        .device_manager
                        .registry
                        .device_recipient_keys()
                        .into_iter()
                        .map(|(id, c, h)| (id, (c, h)))
                        .collect();
                let ratchet = super::pq_ratchet::PqRatchetState::load_or_default(&self.0.path)?;
                for binding in crate::vault::members::list_device_bindings(&self.0.path, member_id)
                {
                    let Some((classic_arr, hybrid_pk)) = recipient_keys.get(&binding.device_id)
                    else {
                        skipped_devices += 1;
                        continue;
                    };
                    if ratchet
                        .ensure_device_not_downgraded(&binding.device_id, hybrid_pk.as_deref())
                        .is_err()
                    {
                        skipped_devices += 1;
                        continue;
                    }
                    let classic_pk = x25519_dalek::PublicKey::from(*classic_arr);
                    if super::keywrap::write_device_keywrap(
                        &self.0.path,
                        binding.device_id,
                        &root,
                        &classic_pk,
                        hybrid_pk.as_deref(),
                    )
                    .is_err()
                    {
                        skipped_devices += 1;
                        continue;
                    }
                    keywraps += 1;
                }
            }
        }
        if matches!(old_role, MemberRole::Admin) && !matches!(new_role, MemberRole::Admin) {
            let seal_key = self.0.devkey_seal();
            if let Ok(privkeys) =
                load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())
            {
                super::min_version::resign_if_signer_not_live_admin(
                    &self.0.path,
                    self.0.device_id,
                    &privkeys.ed25519,
                )?;
            }
        }
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::MemberRoleChanged,
            format!("role changed from {old_role:?} to {new_role:?}"),
        );
        Ok(serde_json::json!({
            "changed": true,
            "member_id": member_id.to_string(),
            "from": old_role,
            "role": new_role,
            "keywraps": keywraps,
            "skipped_devices": skipped_devices,
        }))
    }

    /// Mint a collection (admin-gated). Entries keep their personal keys;
    /// the collection is the grant/organization layer for now.
    pub fn collection_create(&mut self, name: &str) -> Result<Uuid, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        // §6.5 collection_create_authority (decided 2026-09-27): admins
        // only by default; `editors` lets any bound live Editor-or-above
        // create. Viewer and unbound devices refuse either way.
        match self.0.get_settings()?.collection_create_authority {
            crate::vault::manifest::CollectionCreateAuthority::Admins => {
                self.as_view().assert_can_manage_members()?
            }
            crate::vault::manifest::CollectionCreateAuthority::Editors => {
                if self
                    .0
                    .path
                    .join(crate::vault::members::MEMBERS_DIR)
                    .exists()
                {
                    match crate::vault::members::member_role_for_device(
                        &self.0.path,
                        self.0.device_id,
                    ) {
                        Some(crate::vault::members::MemberRole::Viewer) => {
                            return Err(VaultError::InvalidOperation(
                                "creating collections is limited to admins in this space.".into(),
                            )
                            .into());
                        }
                        Some(_) => {}
                        None => {
                            return Err(VaultError::InvalidOperation(
                                "This change can only be made on a managing device.".into(),
                            )
                            .into());
                        }
                    }
                }
            }
        }
        let file = crate::vault::collections::create_collection(
            &self.0.path,
            self.0.unlocked().sgk()?,
            name,
        )?;

        Ok(file.id)
    }

    /// Rename a collection (admin, or the collection's delegated
    /// manager — S3-5).
    pub fn collection_rename(&mut self, id: Uuid, name: &str) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_collection(id)?;
        crate::vault::collections::rename_collection(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &id,
            name,
        )?;
        Ok(())
    }

    /// Delete a collection (admin-gated). Entries stay; grants die.
    /// Family-spaces §3: the family `Shared` collection is a system
    /// collection (its id lives in encrypted settings) and can never be
    /// deleted, and a non-empty collection is refused so items cannot
    /// be orphaned into the flat namespace by one click.
    pub fn collection_delete(&mut self, id: Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        if self.0.get_settings()?.family_shared_collection == Some(id) {
            return Err(VaultError::InvalidOperation(
                "Shared is the family's system collection and cannot be deleted".into(),
            )
            .into());
        }
        let occupied = self
            .0
            .ciphers()
            .list_cipher_meta()?
            .iter()
            .any(|m| m.collection_id == Some(id))
            || self
                .0
                .ciphers()
                .list_archived_meta()?
                .iter()
                .any(|m| m.collection_id == Some(id))
            || self
                .0
                .ciphers()
                .list_trash_entries()?
                .iter()
                .any(|(_, cid)| *cid == Some(id));
        if occupied {
            return Err(VaultError::InvalidOperation(
                "this collection still has entries; move or delete them before deleting the collection".into(),
            )
            .into());
        }
        crate::vault::collections::delete_collection(&self.0.path, &id)
    }

    // ── Groups (S4-2) ─────────────────────────────────────────────────

    /// Mint a group: random Group Key, SGK-sealed, name sealed under
    /// the GK, empty membership.
    pub fn group_create(&mut self, name: &str) -> Result<Uuid, BaluardError> {
        self.as_view().assert_group_admin()?;
        let file =
            crate::vault::groups::create_group(&self.0.path, self.0.unlocked().sgk()?, name)?;
        Ok(file.id)
    }

    /// Rename a group (re-seals the name under the GK).
    pub fn group_rename(&mut self, id: Uuid, name: &str) -> Result<(), BaluardError> {
        self.as_view().assert_group_admin()?;
        crate::vault::groups::rename_group(&self.0.path, self.0.unlocked().sgk()?, &id, name)?;
        Ok(())
    }

    /// Delete a group. Collection grants naming it are pruned; entries
    /// stay.
    pub fn group_delete(&mut self, id: Uuid) -> Result<(), BaluardError> {
        self.as_view().assert_group_admin()?;
        // BL0128: enumerate the affected collections BEFORE the group
        // file (and its grant bookkeeping) is gone.
        let affected: Vec<Uuid> = self
            .as_view()
            .collections_list()?
            .into_iter()
            .filter(|(_, _, grants)| {
                grants
                    .iter()
                    .any(|g| {
                        matches!(
                            g.target,
                            crate::vault::collections::GrantTarget::Group { id: gid } if gid == id
                        )
                    })
            })
            .map(|(cid, _, _)| cid)
            .collect();
        // BL0128: rotate BEFORE the destructive step (the group file,
        // its gkwraps and grant bookkeeping die here) — a crash then
        // leaves the pending marker as the retry state, never an
        // unrotated key with nothing to retry from.
        if !affected.is_empty() {
            let sgk = self.0.unlocked().sgk()?.clone();
            self.as_view().converge_pending_sweeps(&sgk)?;
            for cid in &affected {
                if let Some(rotation) = crate::vault::collections::rotate_key_for_removal(
                    &self.0.path,
                    &sgk,
                    cid,
                    None,
                )? {
                    self.as_view().reencrypt_after_sweep(&rotation)?;
                }
            }
            crate::vault::collections::clear_sweep_pending(&self.0.path);
        }
        crate::vault::groups::delete_group(&self.0.path, self.0.unlocked().sgk()?, &id)?;
        Ok(())
    }

    /// Add a member to a group: membership row + gkwrap mint.
    pub fn group_member_add(&mut self, id: Uuid, member_id: Uuid) -> Result<(), BaluardError> {
        self.as_view().assert_group_admin()?;
        crate::vault::groups::add_group_member(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &id,
            &member_id,
        )?;
        Ok(())
    }

    /// Remove a member from a group: the GK rotates (ckwraps re-seal
    /// under it; collection CKs stay invariant) and the leaver's gkwrap
    /// dies.
    pub fn group_member_remove(&mut self, id: Uuid, member_id: Uuid) -> Result<(), BaluardError> {
        self.as_view().assert_group_admin()?;
        // Membership first: a call naming a non-member must not rotate
        // and re-encrypt every collection the group holds.
        let group = crate::vault::groups::parse_group_file(&self.0.path, &id)?;
        if !group.members.contains(&member_id) {
            return Err(VaultError::InvalidOperation(
                "That person is not in this group.".into(),
            )
            .into());
        }
        // BL0128: the evicted member derived every CK the group could
        // open, so each collection holding a live group grant re-keys —
        // BEFORE the membership is pruned, so a crash leaves the
        // pending marker as the retry state. Crash-window note: between
        // the rotation and the prune, a committed tree would carry the
        // new CK wrapped under the old GK, so an autosync landing in
        // that window could hand the evicted member the new CK from
        // history; the retry state is explicit and any retry rotates
        // again, killing that CK.
        let sgk = self.0.unlocked().sgk()?.clone();
        let affected: Vec<Uuid> = self
            .as_view()
            .collections_list()?
            .into_iter()
            .filter(|(_, _, grants)| {
                grants
                    .iter()
                    .any(|g| {
                        matches!(
                            g.target,
                            crate::vault::collections::GrantTarget::Group { id: gid } if gid == id
                        )
                    })
            })
            .map(|(cid, _, _)| cid)
            .collect();
        if !affected.is_empty() {
            self.as_view().converge_pending_sweeps(&sgk)?;
            for cid in &affected {
                if let Some(rotation) = crate::vault::collections::rotate_key_for_removal(
                    &self.0.path,
                    &sgk,
                    cid,
                    None,
                )? {
                    self.as_view().reencrypt_after_sweep(&rotation)?;
                }
            }
            crate::vault::collections::clear_sweep_pending(&self.0.path);
        }
        crate::vault::groups::remove_group_member(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &id,
            &member_id,
        )?;
        Ok(())
    }

    /// Grant or update access on a collection (admin, or the
    /// collection's delegated manager — S3-5). The target names a
    /// member or a group (S4-2).
    pub fn collection_grant(
        &mut self,
        id: Uuid,
        target: crate::vault::collections::GrantTarget,
        access: crate::vault::collections::CollectionAccess,
        expires_at: Option<u64>,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        match &target {
            // S4-2: group grants write ckwraps under meta/groups — an
            // Admin row. A delegated manager grants PEOPLE, not
            // departments: a group grant from a manage-holder would
            // wedge their commit at every peer's policy walk.
            crate::vault::collections::GrantTarget::Group { .. } => {
                self.as_view().assert_can_manage_members()?;
            }
            crate::vault::collections::GrantTarget::Member { .. } => {
                self.as_view().assert_can_manage_collection(id)?;
            }
        }
        crate::vault::collections::upsert_grant(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &id,
            crate::vault::collections::CollectionGrant {
                target,
                access,
                expires_at,
            },
        )?;
        Ok(())
    }

    /// Revoke one grant (a member's or a group's) on a collection
    /// (admin, or the collection's delegated manager — S3-5).
    pub fn collection_revoke(
        &mut self,
        id: Uuid,
        target: crate::vault::collections::GrantTarget,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        match &target {
            // Revoking a group grant removes the group's ckwrap — also a
            // meta/groups write, so the same admin-only rule applies
            // (delegated managers revoke PEOPLE, not departments).
            crate::vault::collections::GrantTarget::Group { .. } => {
                self.as_view().assert_can_manage_members()?;
            }
            crate::vault::collections::GrantTarget::Member { .. } => {
                self.as_view().assert_can_manage_collection(id)?;
            }
        }
        let sgk = self.0.unlocked().sgk()?.clone();
        match &target {
            crate::vault::collections::GrantTarget::Member { id: member } => {
                // Loud no-access error must survive: a member holding no
                // grant is a caller mistake, not a rotation candidate.
                let (file, _) =
                    crate::vault::collections::open_collection(&self.0.path, &sgk, &id)?;
                if !file
                    .grants
                    .iter()
                    .any(|g| g.target.member_id() == Some(*member))
                {
                    return Err(VaultError::InvalidOperation(
                        "That person has no access to this collection.".into(),
                    )
                    .into());
                }
                // A pending crash-recovery marker must converge first: the
                // rotation below overwrites it.
                self.as_view().converge_pending_sweeps(&sgk)?;
                // Revoke-by-rotation (plan line 153 hardening): the removed
                // member already holds the old key, so deleting the wrap is
                // not enough — the key itself dies and every stored entry
                // re-encrypts. A stale wrap copy wrapping the dead key is
                // worthless, closing the resurrect class for good.
                let Some(rotation) = crate::vault::collections::rotate_key_for_removal(
                    &self.0.path,
                    &sgk,
                    &id,
                    Some(member),
                )?
                else {
                    return Err(VaultError::InvalidOperation(
                        "That collection no longer exists.".into(),
                    )
                    .into());
                };
                self.as_view().reencrypt_after_sweep(&rotation)?;
                crate::vault::collections::clear_sweep_pending(&self.0.path);
            }
            crate::vault::collections::GrantTarget::Group { .. } => {
                // BL0128: revoke-by-rotation for groups too. The evicted
                // members derived the CK through the gkwrap/ckwrap chain
                // and hold it from a clone, so deleting the grant row is
                // not enough — the key itself dies and every stored
                // entry re-encrypts, same contract as the member arm.
                // Rotation runs BEFORE the row is removed: a crash in
                // between leaves the grant row (and the group's ckwrap,
                // re-minted under the new CK by the rotation) in place,
                // so the group keeps working access and a retry simply
                // converges - never a live key with no marker and no
                // grant row to retry from.
                self.as_view().converge_pending_sweeps(&sgk)?;
                let Some(rotation) = crate::vault::collections::rotate_key_for_removal(
                    &self.0.path,
                    &sgk,
                    &id,
                    None,
                )?
                else {
                    return Err(VaultError::InvalidOperation(
                        "That collection no longer exists.".into(),
                    )
                    .into());
                };
                crate::vault::collections::revoke_grant(&self.0.path, &sgk, &id, &target)?;
                self.as_view().reencrypt_after_sweep(&rotation)?;
                crate::vault::collections::clear_sweep_pending(&self.0.path);
            }
        }
        Ok(())
    }

    pub fn collections_sweep(
        &mut self,
    ) -> Result<Vec<crate::vault::collections::ExpiredGrant>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let sgk = self.0.unlocked().sgk()?.clone();
        // Converge a crash-interrupted sweep before the fresh sweep below.
        self.as_view().converge_pending_sweeps(&sgk)?;
        let swept = crate::vault::collections::sweep_expired_grants(&self.0.path, &sgk)?;
        // Carry each key rotation into the entry files. Their item keys
        // derive from the CK (S3-7c path-derived domains), so a rotated CK
        // without this pass destroys every entry in the collection.
        for rot in &swept.rotations {
            self.as_view().reencrypt_after_sweep(rot)?;
        }
        crate::vault::collections::clear_sweep_pending(&self.0.path);
        Ok(swept.removed)
    }

    /// Family-spaces §6: rotate one collection's key now, optionally
    /// evicting a member's grants and wrap in the same pass. Approval
    /// execution runs this for every collection a departing member
    /// could open; re-keying alone is NOT enough on a team vault (the
    /// re-encryption under the new epoch reuses the SAME collection
    /// key, so a thief who extracted it still decrypts everything).
    /// Admin-gated like the sweep. Returns false when the collection
    /// does not exist.
    pub fn collection_rotate_key(
        &mut self,
        id: Uuid,
        evict_member: Option<Uuid>,
    ) -> Result<bool, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let sgk = self.0.unlocked().sgk()?.clone();
        // Converge a crash-interrupted sweep first — this op rewrites
        // the same pending marker.
        self.as_view().converge_pending_sweeps(&sgk)?;
        let Some(rotation) = crate::vault::collections::rotate_key_for_removal(
            &self.0.path,
            &sgk,
            &id,
            evict_member.as_ref(),
        )?
        else {
            return Ok(false);
        };
        self.as_view().reencrypt_after_sweep(&rotation)?;
        crate::vault::collections::clear_sweep_pending(&self.0.path);
        Ok(true)
    }

    /// Mint (or idempotently refresh) the SMK store + per-member wraps.
    /// Admin-gated. The report names live members that can never be
    /// wrapped (legacy rows without an identity wrap pubkey); the 7b
    /// flip gate refuses until that list is empty.
    pub fn space_prepare(
        &mut self,
    ) -> Result<crate::vault::space_meta::PrepareReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        crate::vault::space_meta::prepare(&self.0.path, self.0.unlocked().root()?)
    }

    /// S3-7b: flip the vault to team shape. After this commit:
    /// - the seven member-visible meta derivations take HKDF(SMK);
    /// - member devices stop receiving the Root Key (their device
    ///   keywraps are removed) and unlock via identity seed + space.wrap;
    /// - future rotations stage Root Key wraps for admin devices only.
    ///
    /// Admin-gated. Readiness-gated: every live non-admin member must
    /// carry a usable identity wrap pubkey AND a minted space.wrap, or
    /// the flip refuses (they would be locked out at the next unlock).
    /// Marker-first ordering keeps every crash window recoverable: the
    /// next admin unlock converges any half-flipped files.
    /// Family-spaces §2: record the vault's purpose. `org` rides the
    /// flip journey from a personal vault; `family` is creation-only
    /// (empty vault) so an existing vault can never silently become
    /// the family vault. Once set the purpose is immutable in v1 (the
    /// plaintext settings-pub file carries no approval envelope).
    pub fn space_set_purpose(&mut self, purpose: &str) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let parsed = match purpose {
            "org" => crate::vault::space::SpacePurpose::Org,
            "family" => crate::vault::space::SpacePurpose::Family,
            other => {
                return Err(VaultError::InvalidOperation(format!(
                    "unknown purpose '{other}' (use 'family' or 'org')"
                ))
                .into());
            }
        };
        let current = crate::vault::space::read_purpose(&self.0.path);
        use crate::vault::space::SpacePurpose;
        match (current, parsed) {
            (SpacePurpose::Absent, SpacePurpose::Family) => {
                let empty = self.0.ciphers().list_cipher_meta()?.is_empty()
                    && self.0.ciphers().list_archived_meta()?.is_empty()
                    && self.0.ciphers().list_trash_entries()?.is_empty()
                    && self.as_view().collections_list()?.is_empty();
                if !empty {
                    return Err(VaultError::InvalidOperation(
                        "family purpose can only be set on a new, empty vault; create a dedicated family vault instead".into(),
                    )
                    .into());
                }
            }
            (SpacePurpose::Absent, SpacePurpose::Org) => {
                if crate::vault::space_meta::shape_flipped(&self.0.path)
                    || crate::vault::space::is_space_vault(&self.0.path)
                {
                    return Err(VaultError::InvalidOperation(
                        "this vault already carries a shape; purpose records a personal vault converting to an organization".into(),
                    )
                    .into());
                }
            }
            _ => {
                return Err(VaultError::InvalidOperation(format!(
                    "purpose is already set to '{}'; it cannot change in this version",
                    current.as_str()
                ))
                .into());
            }
        }
        crate::vault::space::set_purpose(&self.0.path, parsed)
    }

    /// Convert a personal vault (empty or populated) into a Family Space:
    /// sets `purpose: "family"`, ensures the `Shared` collection and
    /// `Guardians` group exist, flips to team shape, and enables the
    /// Space Recovery Kit if absent.
    pub fn space_convert_to_family(&mut self) -> Result<FamilyConvertReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        use crate::vault::space::SpacePurpose;
        let current = crate::vault::space::read_purpose(&self.0.path);
        let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);
        match current {
            SpacePurpose::Pair => {
                return Err(VaultError::InvalidOperation(
                    "pair Space cannot be converted to a family vault".into(),
                )
                .into());
            }
            SpacePurpose::Org => {
                return Err(VaultError::InvalidOperation(
                    "organization vault cannot be converted to a family vault".into(),
                )
                .into());
            }
            SpacePurpose::Absent
                if flipped || crate::vault::space::is_space_vault(&self.0.path) =>
            {
                return Err(VaultError::InvalidOperation(
                    "this vault already carries a shape and cannot be converted to a family vault"
                        .into(),
                )
                .into());
            }
            SpacePurpose::Family | SpacePurpose::Absent => {}
        }
        let already_family = current == SpacePurpose::Family && flipped;
        let (shared_collection_id, kit_phrase) = crate::vault::family::setup_family_vault(self.0)?;
        Ok(FamilyConvertReport {
            already_family,
            shared_collection_id,
            kit_phrase,
        })
    }

    pub fn space_flip(&mut self) -> Result<SpaceFlipReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        // Family-spaces §2: the flip is how a vault becomes a family or
        // organization vault, so it demands one of those purposes — a
        // pair Space (two-person cap) must never reach this shape. A
        // purpose-less PERSONAL vault flipping IS an organization
        // conversion, so the org purpose is stamped here (the shipped
        // desktop/mobile flip surfaces call space.flip directly); a
        // legacy pair Space (space:true, no purpose) still refuses.
        if crate::vault::space::read_purpose(&self.0.path)
            == crate::vault::space::SpacePurpose::Absent
            && !crate::vault::space_meta::shape_flipped(&self.0.path)
            && !crate::vault::space::is_space_vault(&self.0.path)
        {
            crate::vault::space::set_purpose(&self.0.path, crate::vault::space::SpacePurpose::Org)?;
        }
        match crate::vault::space::read_purpose(&self.0.path) {
            crate::vault::space::SpacePurpose::Family | crate::vault::space::SpacePurpose::Org => {}
            other => {
                let shown = if other == crate::vault::space::SpacePurpose::Absent {
                    "none".to_string()
                } else {
                    other.as_str().to_string()
                };
                return Err(VaultError::InvalidOperation(format!(
                    "flipping to team shape needs a family or organization purpose (this vault's purpose: {shown})"
                ))
                .into());
            }
        }
        let already = crate::vault::space_meta::shape_flipped(&self.0.path);
        if already {
            // Idempotent: report, converge leftovers, strip any re-grown
            // member keywraps (e.g. from a pre-flip enrollment sync).
            let removed = self.as_view().strip_member_keywraps();
            return Ok(SpaceFlipReport {
                already_flipped: true,
                files_reencrypted: 0,
                keywraps_removed: removed,
            });
        }

        // Readiness: prepare is idempotent and closes mint/pending gaps.
        let report = crate::vault::space_meta::prepare(&self.0.path, self.0.unlocked().root()?)?;
        let mut blocked = Vec::new();
        let members = crate::vault::members::list_members(&self.0.path)?;
        for m in members
            .iter()
            .filter(|m| m.removed.is_none() && m.reset.is_none())
        {
            let is_admin = matches!(
                m.role,
                crate::vault::members::MemberRole::Owner | crate::vault::members::MemberRole::Admin
            );
            if is_admin {
                continue;
            }
            let usable = m
                .identity_wrap_pubkey
                .as_deref()
                .and_then(|k| crate::vault::collections::wrap_pubkey_bytes(k).ok())
                .is_some();
            if !usable || !crate::vault::space_meta::has_space_wrap(&self.0.path, &m.id) {
                blocked.push(m.id);
            }
        }
        if !blocked.is_empty() {
            let _ = report;
            return Err(VaultError::InvalidOperation(format!(
                "cannot flip: {} member(s) have no usable identity wrap or space wrap yet; run prepare after they re-verify ({})",
                blocked.len(),
                blocked
                    .iter()
                    .map(|u| u.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .into());
        }

        // Snapshot the five tracked meta files under the CURRENT (Root
        // Key) derivation, before the marker moves the IKM. The avatar
        // rides the same domain; snapshot its bytes too when present.
        let folders = self.0.ciphers().list_folders()?;
        let tags = self.0.ciphers().list_tags()?;
        let profile = self.0.load_profile()?;
        let settings = self.0.get_settings()?;
        let contacts = self.0.peers().load_contacts()?;
        // Device names ride settings.enc under the OUTGOING derivation;
        // the post-marker save reads nothing from disk.
        let device_names = self.0.stored_device_names()?;
        let p2p_node_ids = self.0.stored_p2p_node_ids()?;
        let p2p_enabled_map = self.0.stored_p2p_enabled_map()?;
        let avatar_path = self.0.path.join("meta/avatar.enc");
        let avatar_bytes = avatar_path
            .exists()
            .then(|| std::fs::read(&avatar_path).ok())
            .flatten()
            .and_then(|blob| self.0.decrypt_avatar_blob(&blob).ok());

        // Point of no return: the marker switches every device's unlock
        // and meta derivation. Files converge after (crash-safe: the next
        // admin unlock re-runs convergence).
        crate::vault::space_meta::write_shape_marker(
            &self.0.path,
            self.0.unlocked().current_epoch,
        )?;
        let smk = crate::vault::space_meta::open_store(&self.0.path, self.0.unlocked().root()?)?;
        self.0.unlocked_mut().smk = Some(smk);

        // Re-seal the tracked meta files under the new derivation.
        let mut files = 0usize;
        self.0.ciphers().save_folders(&folders)?;
        files += 1;
        let index = crate::vault::manifest::TagIndex {
            tags,
            updated_at: crate::vault::templates::now_secs(),
        };
        self.0.ciphers().save_tags_enc(&index)?;
        files += 1;
        self.0.save_profile(&profile)?;
        files += 1;
        self.0.write_settings_with_names(
            &settings,
            if device_names.is_empty() {
                None
            } else {
                Some(device_names)
            },
            if p2p_node_ids.is_empty() {
                None
            } else {
                Some(p2p_node_ids)
            },
            (!p2p_enabled_map.is_empty()).then_some(p2p_enabled_map),
        )?;
        files += 1;
        self.0.peers().save_contacts(&contacts)?;
        files += 1;

        // The avatar joins the member-visible domain so members can
        // actually see it; counted only when one exists.
        if let Some(bytes) = avatar_bytes {
            let key = zeroize::Zeroizing::new(self.0.derive_avatar_key()?);
            let new_blob = crate::vault::avatar::encrypt_avatar(&key, &bytes)?;
            super::write_vault_file(&avatar_path, &new_blob)?;
            files += 1;
        }

        // Team members stop receiving the Root Key, effective immediately.
        let keywraps_removed = self.as_view().strip_member_keywraps();

        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::AccessGranted,
            "space switched to team shape; members now hold scoped keys only",
        );
        Ok(SpaceFlipReport {
            already_flipped: false,
            files_reencrypted: files,
            keywraps_removed,
        })
    }

    /// Submit a JIT ask for collection access (any live member, any role).
    /// The ask ships to the repo via autosync; approvers see it in
    /// [`Self::access_requests_inbox`] after their next pull.
    pub fn collection_access_request(
        &mut self,
        collection_id: Uuid,
        access: crate::vault::collections::CollectionAccess,
        note: &str,
    ) -> Result<Uuid, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("This device is not a member of this vault.".into())
            })?;
        let (collection, _) = crate::vault::collections::open_collection(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &collection_id,
        )?;
        crate::vault::access_requests::submit_request(
            &self.0.path,
            member_id,
            &collection,
            access,
            note,
        )
    }

    /// Withdraw one of the caller's own pending asks.
    pub fn withdraw_access_request(&mut self, request_id: Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("This device is not a member of this vault.".into())
            })?;
        crate::vault::access_requests::withdraw_request(&self.0.path, member_id, request_id)
    }

    /// Approve a JIT ask: issue the grant (the admin may override access
    /// and set an expiry; the granted collection and requester always come
    /// from the sealed ask) and consume the request file. Admin-gated:
    /// consuming another member's request file writes outside the own
    /// subtree, and delegated managers have no such reach (S3-5 boundary).
    pub fn approve_access_request(
        &mut self,
        requester_member_id: Uuid,
        request_id: Uuid,
        access: Option<crate::vault::collections::CollectionAccess>,
        expires_at: Option<u64>,
    ) -> Result<crate::vault::access_requests::AccessRequestRow, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let approver = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("This device is not a member of this vault.".into())
            })?;
        let row = crate::vault::access_requests::open_inbox_row_with_hybrid(
            &self.0.path,
            requester_member_id,
            request_id,
            approver,
            identity.wrapping_secret(),
            Some(&identity.hybrid_wrapping_secret_bytes()[..]),
            self.0.unlocked().sgk()?,
        )?;
        let final_access = access.unwrap_or(row.access);
        // The askable set is read/write (refused at submit); a crafted or
        // overridden manage approval must refuse here too — manage grants
        // go through collections.grant, never the inbox (review F1).
        if final_access == crate::vault::collections::CollectionAccess::Manage {
            return Err(VaultError::InvalidOperation(
                "Manage access cannot be granted through a request approval.".into(),
            )
            .into());
        }
        crate::vault::collections::upsert_grant(
            &self.0.path,
            self.0.unlocked().sgk()?,
            &row.collection_id,
            crate::vault::collections::CollectionGrant {
                target: crate::vault::collections::GrantTarget::Member {
                    id: requester_member_id,
                },
                access: final_access,
                expires_at,
            },
        )?;
        crate::vault::access_requests::consume_request(
            &self.0.path,
            requester_member_id,
            request_id,
        )?;
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::AccessGranted,
            format!(
                "granted {} access to {} on collection \"{}\"",
                row.requester_name,
                match final_access {
                    crate::vault::collections::CollectionAccess::Read => "view",
                    crate::vault::collections::CollectionAccess::Write
                    | crate::vault::collections::CollectionAccess::Manage => "edit",
                },
                row.collection_name.as_deref().unwrap_or("a collection"),
            ),
        );
        Ok(row)
    }

    /// Deny a JIT ask: consume the request file, grant nothing. Admin-gated
    /// (same reason as approval).
    pub fn deny_access_request(
        &mut self,
        requester_member_id: Uuid,
        request_id: Uuid,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        crate::vault::access_requests::consume_request(
            &self.0.path,
            requester_member_id,
            request_id,
        )?;
        let name = crate::vault::members::member_file_by_id(&self.0.path, requester_member_id)
            .map(|m| m.display_name)
            .unwrap_or_else(|| "unknown".into());
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::AccessDenied,
            format!("denied an access request from {name}"),
        );
        Ok(())
    }

    /// Publish (or replace/clear) the plaintext collection catalog (admin
    /// surface; the git policy's meta/collections/** Admin row is the
    /// enforcement twin).
    pub fn catalog_publish(
        &mut self,
        entries: Vec<crate::vault::access_requests::CatalogEntry>,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        crate::vault::access_requests::catalog_set(&self.0.path, self.0.unlocked().sgk()?, entries)
    }

    /// S1a-4: reconcile the address book against member identity records
    /// after a sync. A Verified contact whose pubkey no longer matches
    /// its member's current identity (the member rotated) drops to
    /// Channel — the trust reset that makes rotation visible and
    /// contestable. Returns the downgraded identity pubkeys.
    pub fn reconcile_stale_member_contacts(&mut self) -> Result<Vec<String>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let downgraded = crate::vault::contacts::reconcile_stale_contacts(
            &self.0.path,
            &*self.0.peers().contacts_key()?,
        )?;
        // S1b-1: activity log (best-effort).
        if !downgraded.is_empty() {
            self.as_view().emit_share_event(
                crate::vault::events::ShareEventKind::ContactTrustReset,
                format!(
                    "trust reset for {} contact(s): their identity was rotated or removed",
                    downgraded.len()
                ),
            );
        }
        Ok(downgraded)
    }

    /// S1a-2: mint a one-time member invite (owner side). The returned
    /// code travels out-of-band; the repo-side pending file records only
    /// the role and the secret hash. Consumed at approval.
    pub fn invite_create(
        &mut self,
        role: crate::vault::members::MemberRole,
        transport_username: Option<String>,
    ) -> Result<String, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        self.as_view().assert_invite_authority()?;
        crate::vault::members::create_invite(
            &self.0.path,
            self.0.vault_id,
            role,
            None,
            transport_username,
            None,
            false,
        )
    }

    /// S1a-5: member reset (§5.F-8 / scenario L — "tablet died, phrase
    /// gone", the #1 family ticket). Admin-only, never on the owner row,
    /// never on yourself. Tombstones the old row (identity dead,
    /// bindings inert, contacts reconcile to Channel) and returns the
    /// successor member id plus a one-time reset invite code: the member
    /// rejoins through the normal ceremony (introduce → approve) and the
    /// approval binds the successor row. Entries are preserved.
    pub fn member_reset(
        &mut self,
        member_id: uuid::Uuid,
        replacement_template: Option<crate::vault::templates::EmbeddedTemplate>,
    ) -> Result<(uuid::Uuid, String), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        // Review F5: the self guard fires BEFORE the gate — a self-reset
        // must fail outright, never record a pending ask to reset
        // yourself.
        if crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            == Some(member_id)
        {
            return Err(VaultError::InvalidOperation(
                "resetting your own member row would lock you out".into(),
            )
            .into());
        }
        self.as_view().quorum_gate(
            "member_reset",
            &serde_json::json!({ "member_id": member_id }),
        )?;
        // Family-spaces section 5: a flagged minor keeps the flag
        // across a reset (a new tablet does not grow the child up).
        // Read BEFORE the tombstone; re-seal under the successor id.
        let was_minor = crate::vault::family::minor_record_exists(&self.0.path, &member_id);
        let (successor, code) = crate::vault::members::reset_member(
            &self.0.path,
            self.0.vault_id,
            member_id,
            replacement_template,
        )?;
        // S4-2: group memberships die with the reset — the successor
        // re-joins fresh, and each affected group's GK rotates so the
        // reset row's gkwrap opens nothing (review F3). The successor
        // can be re-added to groups by an admin.
        crate::vault::groups::prune_member(&self.0.path, self.0.unlocked().sgk()?, &member_id)?;
        if was_minor {
            crate::vault::family::write_minor_record(
                &self.0.path,
                self.0.unlocked().root()?,
                &successor,
                true,
            )?;
        }
        // S3-7a: the successor row re-joins with a fresh identity, so the
        // stale identity-keyed wrap is dead mail. Best-effort (the 7b
        // gate counts it via status; prepare re-mints on the new card).
        let _ = crate::vault::space_meta::remove_space_wrap(&self.0.path, &member_id);
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::MemberReset,
            format!("member reset; re-join with the new invite (successor {successor})"),
        );
        Ok((successor, code))
    }

    pub fn member_remove(
        &mut self,
        member_ids: &[uuid::Uuid],
    ) -> Result<MemberRemovalReport, BaluardError> {
        self.member_remove_with_reason(member_ids, "removed")
    }

    /// Family-spaces §6: the tombstone reason distinguishes an approved
    /// departure ("left") from an admin removal ("removed"); it rides the
    /// plaintext row and the activity log.
    pub fn member_remove_with_reason(
        &mut self,
        member_ids: &[uuid::Uuid],
        reason: &str,
    ) -> Result<MemberRemovalReport, BaluardError> {
        // Quorum: satisfied when THIS handle's precheck already consumed
        // the approval (the strike-ordering chain); a direct core caller
        // without that chain gates here. Either way exactly one gate.
        {
            let mut sorted = member_ids.to_vec();
            sorted.sort();
            let digest = crate::vault::approvals::op_digest(
                "member_remove",
                &serde_json::json!({ "member_ids": sorted }),
            );
            if self
                .0
                .quorum_satisfied
                .lock()
                .expect("quorum flag")
                .as_ref()
                == Some(&("member_remove".to_string(), digest.clone()))
            {
                *self.0.quorum_satisfied.lock().expect("quorum flag") = None;
            } else {
                self.as_view().quorum_gate(
                    "member_remove",
                    &serde_json::json!({ "member_ids": sorted }),
                )?;
            }
        }
        // P8c-2: the pre-flight is the single source of truth for removal
        // authorization + validation, and it returns the transport seats
        // to strike. The daemon route calls THIS SAME fn before its
        // provider strikes, so seat ops can never run for an
        // unauthorized caller or an invalid batch.
        let transport_usernames = self
            .as_view()
            .member_remove_precheck_inner(member_ids, false)?;

        // ── Offboard: tombstone rows, strike seats, rotate once ──
        let mut removed_members = Vec::new();
        let mut removed_devices_set = std::collections::BTreeSet::new();
        // S1a-6 review: prune the ENCRYPTED activity index (not just the
        // legacy plaintext) — DeviceActivityIndex::remove_device would
        // otherwise create an empty plaintext file that shadows the real
        // activity.enc history on the next load.
        let mut activity = self.0.load_activity_enc()?;
        for id in member_ids {
            // Groups BEFORE the roster tombstone: the strict prune fails
            // closed on a damaged group, and running it first means a
            // failure never strands a half-removed member whose retry
            // path would see the row already gone.
            crate::vault::groups::prune_member(&self.0.path, self.0.unlocked().sgk()?, id)?;
            let devices = crate::vault::members::remove_member(&self.0.path, *id, reason)?;
            removed_members.push(*id);
            // S4-2 (review F3): group memberships die with the removal —
            // each affected group's GK rotates while the CURRENT SGK is
            // still held, so the removed member's gkwrap opens nothing
            // going forward.
            // S3-7a: the removed member's identity-keyed wrap dies with
            // the tombstone (same semantics as the collection wraps).
            let _ = crate::vault::space_meta::remove_space_wrap(&self.0.path, id);
            for device in devices {
                if device == self.0.device_id {
                    continue; // defense in depth: the actor's own seat stays
                }
                let _ = self.0.device_manager.registry.revoke(device);
                activity.devices.remove(&device.to_string());
                let _ =
                    std::fs::remove_file(self.0.path.join(format!("meta/keywrap/{device}.json")));
                removed_devices_set.insert(device);
            }
        }
        self.0.save_activity_enc(&activity)?;
        self.0.sync_registry_from_device_manager();
        self.0.device_manager.auto_save_result()?;
        {
            let seal_key = self.0.devkey_seal();
            if let Ok(privkeys) =
                load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())
            {
                super::min_version::resign_if_signer_not_live_admin(
                    &self.0.path,
                    self.0.device_id,
                    &privkeys.ed25519,
                )?;
            }
        }
        self.0.keys_mut().rotate_root_key_internal(&[])?;
        // S3-7a (review F4): the removed member knew the SMK, so retire
        // it under the fresh root. Best-effort in this additive slice
        // (nothing is SMK-encrypted yet); status surfaces any gap and
        // the 7b flip makes this authoritative.
        if crate::vault::space_meta::status(&self.0.path, self.0.unlocked().root()?)
            .map(|s| s.prepared)
            .unwrap_or(false)
        {
            // Crash recovery: record the OUTGOING SMK before the store
            // flips, so a crash between the rotation and the meta re-seal
            // converges at the next admin unlock. Local-only, gitignored,
            // carries the retired key until the re-seal is confirmed.
            if let Some(old_smk) = self.0.unlocked().smk.clone() {
                let _ = crate::vault::space_meta::write_smk_pending(&self.0.path, &old_smk);
            }
            if let Ok((_, new_smk)) =
                crate::vault::space_meta::rotate(&self.0.path, self.0.unlocked().root()?)
                && self.0.reseal_meta_after_smk_rotate(new_smk)
            {
                crate::vault::space_meta::clear_smk_pending(&self.0.path);
            }
        }
        let new_epoch = match &self.0.state {
            VaultState::Unlocked(u) => u.current_epoch,
            VaultState::Locked => return Err(VaultError::Locked.into()),
        };
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::MemberRemoved,
            format!(
                "removed {} member(s); {} device seat(s) struck; vault re-keyed",
                removed_members.len(),
                removed_devices_set.len()
            ),
        );
        Ok(MemberRemovalReport {
            removed_members,
            removed_devices: removed_devices_set.into_iter().collect(),
            new_epoch,
            transport_usernames,
        })
    }

    /// S1a-7: ownership transfer (§4.2, first-class action). Owner-only:
    /// the actor's member row must carry the Owner role (disk-backed).
    /// Demotes the old owner to Admin, promotes the successor to Owner
    /// with SelfTrust; exactly one Owner row once the commit lands.
    /// Provider repo transfer + adopt semantics stay with the provider
    /// layer (S1b collaborator ops) — this is the vault-side role
    /// change.
    pub fn transfer_ownership(&mut self, new_member_id: uuid::Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        // S1a-7 review: gate on the ACTOR'S OWN role (disk-backed), not
        // on owner_member_id equality — in the abnormal two-owner state
        // (crash between the transfer's two writes) owner_member_id
        // resolves arbitrarily, and an equality gate would strand the
        // recovery. An owner-role actor can always re-run the transfer,
        // which demotes the extra owner.
        let actor_role =
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id);
        if actor_role != Some(crate::vault::members::MemberRole::Owner)
            && actor_role != Some(crate::vault::members::MemberRole::Admin)
        {
            return Err(VaultError::InvalidOperation(
                "only the owner can transfer ownership".into(),
            )
            .into());
        }
        let Some(old_member_id) = crate::vault::members::owner_member_id(&self.0.path) else {
            return Err(
                VaultError::InvalidOperation("this vault has no owner member row".into()).into(),
            );
        };
        // The ask's digest binds BOTH ids: a changed owner means a
        // different digest, so a stale ask can never execute against a
        // new owner (the claim's rule).
        let params = serde_json::json!({
            "new_member_id": new_member_id,
            "old_owner_id": old_member_id,
        });
        if actor_role == Some(crate::vault::members::MemberRole::Owner) {
            // Initiator path: the owner consents by calling. Wave-39
            // rule (deterministic refusals precede the gate): a
            // self-transfer or a nonexistent/tombstoned successor must
            // fail outright, never record a pending ask that can never
            // execute and burn a co-approval. Mirrors ownership_claim's
            // pre-flight.
            if new_member_id == old_member_id {
                return Err(
                    VaultError::InvalidOperation("you already own this vault".into()).into(),
                );
            }
            let target = crate::vault::members::member_file_by_id(&self.0.path, new_member_id)
                .ok_or_else(|| {
                    VaultError::InvalidOperation("that member row does not exist".into())
                })?;
            if target.reset.is_some() || target.removed.is_some() {
                return Err(VaultError::InvalidOperation(
                    "that member row is gone; ownership cannot be transferred to it".into(),
                )
                .into());
            }
            // A fresh ask supersedes the owner's earlier transfer asks
            // (a new target invalidates the old one).
            crate::vault::approvals::consume_other_of_kind(
                &self.0.path,
                "transfer_ownership",
                &self.as_view().gate_digest("transfer_ownership", &params),
            )?;
            self.as_view().quorum_gate("transfer_ownership", &params)?;
        } else {
            // Confirmer path (review round): the house quorum pattern is
            // re-call-to-confirm, so at a raised threshold an ADMIN must
            // be able to complete the owner's ask. An admin can only
            // confirm a pending owner-initiated ask — never start one,
            // because a voluntary transfer's consent IS the owner's
            // call. Deterministic target checks precede the gate here
            // too, so a dead target cannot burn the co-approval; the
            // digest binds the owner of record, so a swapped owner
            // makes the ask unmatchable.
            let target = crate::vault::members::member_file_by_id(&self.0.path, new_member_id)
                .ok_or_else(|| {
                    VaultError::InvalidOperation("that member row does not exist".into())
                })?;
            if target.reset.is_some() || target.removed.is_some() {
                return Err(VaultError::InvalidOperation(
                    "that member row is gone; ownership cannot be transferred to it".into(),
                )
                .into());
            }
            let digest = self.as_view().gate_digest("transfer_ownership", &params);
            let matching = crate::vault::approvals::list_pending(&self.0.path)
                .iter()
                .any(|p| p.kind == "transfer_ownership" && p.params_digest == digest);
            if !matching {
                return Err(VaultError::InvalidOperation(
                    "no pending ownership transfer to confirm; the owner starts a transfer, then an admin confirms it"
                        .into(),
                )
                .into());
            }
            self.as_view().quorum_gate("transfer_ownership", &params)?;
        }
        let demoted = old_member_id;
        crate::vault::members::commit_ownership_swap(&self.0.path, old_member_id, new_member_id)?;
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::OwnershipTransferred,
            format!("ownership transferred (member {demoted} is now admin)"),
        );
        Ok(())
    }

    pub fn ownership_claim(&mut self, new_owner_id: uuid::Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let actor_role =
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id);
        if actor_role != Some(crate::vault::members::MemberRole::Admin) {
            return Err(
                VaultError::InvalidOperation("only an admin can claim ownership".into()).into(),
            );
        }
        let Some(old_member_id) = crate::vault::members::owner_member_id(&self.0.path) else {
            return Err(
                VaultError::InvalidOperation("this vault has no owner member row".into()).into(),
            );
        };
        if old_member_id == new_owner_id {
            return Err(VaultError::InvalidOperation("you already own this vault".into()).into());
        }
        // Review F6: pre-flight the target row BEFORE the gate — a
        // nonexistent or tombstoned claimant would otherwise burn real
        // approvals on an ask that can never execute.
        let target = crate::vault::members::member_file_by_id(&self.0.path, new_owner_id)
            .ok_or_else(|| VaultError::InvalidOperation("that member row does not exist".into()))?;
        if target.reset.is_some() || target.removed.is_some() {
            return Err(VaultError::InvalidOperation(
                "that member row is gone; ownership cannot be claimed for it".into(),
            )
            .into());
        }
        // Family-spaces §5 target guard, shared with the swap: minors
        // never receive ownership, and on family purpose the target
        // must hold Admin rank. Pair/org vaults keep their existing
        // semantics (the swap path carries them).
        if crate::vault::family::minor_record_exists(&self.0.path, &new_owner_id) {
            return Err(
                VaultError::InvalidOperation("a minor cannot receive ownership".into()).into(),
            );
        }
        if crate::vault::space::is_family(&self.0.path)
            && target.role != crate::vault::members::MemberRole::Admin
        {
            return Err(VaultError::InvalidOperation(
                "on a family vault, ownership passes only to an admin".into(),
            )
            .into());
        }
        // D61 contest window (family-spaces v1.1 step 8a): on a family
        // vault whose owner row is still live, a confirmed claim does
        // not execute at once. The owner learns (synced record plus
        // activity) and may cancel; the claim re-touch executes only
        // after the window. A tombstoned owner row is succession, not
        // contest - it executes immediately on every vault shape.
        let old_row_live = crate::vault::members::member_file_by_id(&self.0.path, old_member_id)
            .map(|f| f.removed.is_none() && f.reset.is_none())
            .unwrap_or(false);
        if crate::vault::space::is_family(&self.0.path) && old_row_live {
            if let Some(record) = crate::vault::members::ownership_contest_elapsed(
                &self.0.path,
                old_member_id,
                new_owner_id,
            ) {
                // The elapsed record must still PROVE the gate: its
                // embedded signatures re-verify against the live member
                // rows and the live threshold, over this exact ask. A
                // hand-written or legacy record (ids and timestamps
                // alone) never executes. A FAILED verification consumes
                // the record and falls through to the gated re-arm —
                // refusing outright would wedge the claim on the very
                // record that is broken.
                let ask = serde_json::json!({
                    "new_owner_id": new_owner_id,
                    "old_owner_id": old_member_id,
                });
                if self
                    .as_view()
                    .verify_contest_approvals(&record, &ask)
                    .is_err()
                {
                    crate::vault::members::consume_ownership_contest(&self.0.path);
                } else {
                    crate::vault::members::consume_ownership_contest(&self.0.path);
                    crate::vault::members::commit_ownership_swap(
                        &self.0.path,
                        old_member_id,
                        new_owner_id,
                    )?;
                    self.as_view().emit_share_event(
                        crate::vault::events::ShareEventKind::OwnershipClaimed,
                        format!(
                            "ownership claimed from member {old_member_id} by member {new_owner_id} after the contest window opened {} (confirmed {}); every device sees this on its next sync",
                            SpaceAccessView::iso_date_utc(record.window_until),
                            SpaceAccessView::iso_date_utc(record.confirmed_at),
                        ),
                    );
                    return Ok(());
                }
            } else if let Some(pending) =
                crate::vault::members::load_ownership_contest(&self.0.path)
                && pending.old_owner_id == old_member_id
                && pending.new_owner_id == new_owner_id
            {
                let left = pending
                    .window_until
                    .saturating_sub(crate::vault::members::unix_now_pub());
                return Err(VaultError::InvalidOperation(format!(
                        "the claim is confirmed but not executed: the current owner may cancel it for {} more days; run the claim again after that to complete it",
                        left / 86_400 + 1
                    ))
                    .into());
            }
            // A different ask is on file; fall through and let the
            // fresh (gated) claim supersede it.
            let record = {
                let grant = self.as_view().quorum_gate_grant(
                    "ownership_claim",
                    &serde_json::json!({
                        "new_owner_id": new_owner_id,
                        "old_owner_id": old_member_id,
                    }),
                )?;
                crate::vault::members::write_ownership_contest(
                    &self.0.path,
                    old_member_id,
                    new_owner_id,
                    grant.entries,
                    grant.params_digest,
                    grant.nonce,
                    grant.ask_initiated_at,
                )?
            };
            self.as_view().emit_share_event(
                crate::vault::events::ShareEventKind::OwnershipClaimed,
                format!(
                    "ownership claim from member {new_owner_id} is pending; the current owner may cancel it until {} (claim again after that date to complete)",
                    SpaceAccessView::iso_date_utc(record.window_until)
                ),
            );
            return Err(VaultError::InvalidOperation(
                "the claim is confirmed but not executed: the current owner may cancel it during the contest window; run the claim again after that to complete it".into(),
            )
            .into());
        }
        self.as_view().quorum_gate(
            "ownership_claim",
            &serde_json::json!({
                "new_owner_id": new_owner_id,
                "old_owner_id": old_member_id,
            }),
        )?;
        crate::vault::members::commit_ownership_swap(&self.0.path, old_member_id, new_owner_id)?;
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::OwnershipClaimed,
            format!(
                "ownership claimed from member {old_member_id} by member {new_owner_id}; every device sees this on its next sync"
            ),
        );
        Ok(())
    }

    /// D61 contest window, owner side: the current owner cancels a
    /// pending ownership claim, killing its contest record. Owner-only
    /// by role; any pending record dies even if it names another
    /// claimant (the owner's cancel is absolute while they hold the
    /// chair). Admin-gated vaults only - there is nothing to cancel
    /// elsewhere.
    pub fn ownership_contest_cancel(&mut self) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let actor_role =
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id);
        if actor_role != Some(crate::vault::members::MemberRole::Owner) {
            return Err(VaultError::InvalidOperation(
                "only the current owner can cancel a claim".into(),
            )
            .into());
        }
        let Some(pending) = crate::vault::members::load_ownership_contest(&self.0.path) else {
            return Err(
                VaultError::InvalidOperation("no ownership claim is pending".into()).into(),
            );
        };
        crate::vault::members::consume_ownership_contest(&self.0.path);
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::OwnershipClaimed,
            format!(
                "the current owner cancelled the pending ownership claim from member {}",
                pending.new_owner_id
            ),
        );
        Ok(())
    }

    /// S1a-8: stage a received introduction into the repo-backed join
    /// queue (meta/requests/). The admin received the intro code
    /// out-of-band; staging makes the handoff listable, deniable, and
    /// auditable. Admin-gated.
    pub fn join_queue_submit(&mut self, intro_code: &str) -> Result<uuid::Uuid, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let intro = crate::vault::members::Introduction::decode(intro_code)?;
        if intro.vault_id != self.0.vault_id {
            return Err(VaultError::InvalidOperation(
                "introduction is for a different vault".into(),
            )
            .into());
        }
        crate::vault::members::submit_request(&self.0.path, &intro)
    }

    /// S1a-8: approve a queued request through the STANDARD approval
    /// path (all verification — secret, elevated-role dial gate,
    /// identity binding — happens there). The request file is consumed
    /// only on success: a refused approval stays queued for retry.
    pub fn approve_queued_join(&mut self, req_id: uuid::Uuid) -> Result<Uuid, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let intro = crate::vault::members::read_request(&self.0.path, req_id)?;
        let code = intro.encode()?;
        let member_id = self.approve_join(&code)?;
        crate::vault::members::consume_request(&self.0.path, req_id)?;
        Ok(member_id)
    }

    /// S1a-8: deny (drop) a queued request. Admin-gated.
    pub fn deny_queued_join(&mut self, req_id: uuid::Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        crate::vault::members::consume_request(&self.0.path, req_id)
    }

    /// S1a-2: approve a joiner's introduction (owner side, unlocked).
    /// Verifies the code against the repo-side pending invite, enrolls
    /// the joiner's device, wraps the Root Key to the joiner's device
    /// key (P3-style keywrap), and writes the member record + binding
    /// with the invite's role. The artifacts reach the joiner through
    /// the normal sync cycle; the joiner unlocks with their own password
    /// via their device-local member unlock material.
    pub fn approve_join(&mut self, intro_code: &str) -> Result<Uuid, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let intro = crate::vault::members::Introduction::decode(intro_code)?;
        // S1a-8 review: newline discipline applies at APPROVAL too, not
        // just staging — the display name lands in the member record and
        // later newline-delimited payloads.
        if intro.display_name.contains(['\n', '\r']) {
            return Err(VaultError::InvalidOperation(
                "introduction display name contains newlines".into(),
            )
            .into());
        }
        if intro.vault_id != self.0.vault_id {
            return Err(VaultError::InvalidOperation(
                "introduction is for a different vault".into(),
            )
            .into());
        }
        // Trust dial (S1a-3): peek the invite role BEFORE consuming — a
        // failed gate leaves the invite intact for retry after the code
        // check. Roles above Editor require the joiner's contact card to
        // be Verified in the address book (Level 2 code check);
        // Editor/Viewer invites need no card.
        let invite = crate::vault::members::read_pending_invite(&self.0.path, intro.invite_id)?;
        // S1a-7 review: Owner invites are unmintable — refuse any that
        // predate that rule (defense in depth at approval too).
        if invite.role == crate::vault::members::MemberRole::Owner {
            return Err(VaultError::InvalidOperation(
                "ownership cannot be invited; use transfer_ownership".into(),
            )
            .into());
        }
        // S1a-5: reset invites gate on the SUCCESSOR row's role, not the
        // invite's — a stale or tampered invite must not downgrade the
        // gate below what the admin-fixed row carries.
        let target_row_role = invite
            .target_member
            .and_then(|t| crate::vault::members::member_file_by_id(&self.0.path, t))
            .map(|row| row.role);
        let effective_role = target_row_role.unwrap_or(invite.role);
        // S2 IS-5: the pair policy also holds at approval — an invite
        // minted before the shape was set, or a second member binding
        // mid-ceremony, must not breach the cap here. Reset approvals
        // pass: the successor row is unbound, so the cap counts only
        // joined members.
        crate::vault::space::pair_gate(&self.0.path, effective_role)?;
        // S3-4 review: an invite's embedded grants are bounded at mint
        // (MAX_GRANTS_PER_TEMPLATE). More than that in a git-synced
        // invite file means tampering — and the approval loop would run
        // an unbounded number of encrypt+wrap operations under the
        // vault lock. Refuse BEFORE any mutation so the invite and the
        // queue entry stay intact.
        if let Some(template) = &invite.template
            && template.grants.len() > crate::vault::templates::MAX_GRANTS_PER_TEMPLATE
        {
            return Err(VaultError::InvalidOperation("This invite is not valid.".into()).into());
        }
        // S1a-5: an invite whose role disagrees with the admin-fixed
        // successor row is stale or tampered — refuse BEFORE consuming
        // so the invite survives for the admin to correct.
        if let Some(row_role) = target_row_role
            && invite.role != row_role
        {
            return Err(VaultError::InvalidOperation(
                "reset invite role does not match the successor row".into(),
            )
            .into());
        }
        // S1a-8 review: ALL read-only validation happens in the peek
        // phase — the successor row's health (a reset invite whose
        // target vanished, is tombstoned, or is already joined must not
        // burn the invite) and the introduced key hex (parse failures
        // must not strand a half-approval). Mutations start at consume.
        if let Some(target) = invite.target_member {
            let row = crate::vault::members::member_file_by_id(&self.0.path, target).ok_or_else(
                || {
                    VaultError::InvalidOperation(
                        "reset invite names a successor row that does not exist".into(),
                    )
                },
            )?;
            if row.reset.is_some() || row.removed.is_some() {
                return Err(VaultError::InvalidOperation(
                    "reset invite names a tombstoned row".into(),
                )
                .into());
            }
            if row.identity_signing_pubkey.is_some() {
                return Err(VaultError::InvalidOperation(
                    "successor row already joined; issue a new reset".into(),
                )
                .into());
            }
        }
        let enc_bytes: [u8; 32] = hex::decode(&intro.encryption_public_key)
            .map_err(|_| VaultError::Corrupt("intro encryption key".into()))?
            .try_into()
            .map_err(|_| VaultError::Corrupt("intro encryption key length".into()))?;
        let hybrid_enc_bytes: Option<Vec<u8>> =
            match intro
                .hybrid_encryption_public_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(h) => Some(super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(
                    || VaultError::Corrupt("intro hybrid encryption key invalid".into()),
                )?),
                None => None,
            };
        let sig_bytes: [u8; 32] = hex::decode(&intro.signing_public_key)
            .map_err(|_| VaultError::Corrupt("intro signing key".into()))?
            .try_into()
            .map_err(|_| VaultError::Corrupt("intro signing key length".into()))?;
        let elevated = matches!(
            effective_role,
            crate::vault::members::MemberRole::Admin | crate::vault::members::MemberRole::Owner
        );
        if elevated {
            let Some(card) = intro.contact_card.as_ref() else {
                return Err(VaultError::InvalidOperation(
                    "elevated roles require the joiner's contact card".into(),
                )
                .into());
            };
            card.verify()?;
            // The card alone proves nothing about the DEVICE claiming the
            // role: the introduction must be signed by the card's
            // identity key over the device-key payload, binding the two.
            let Some(identity_sig) = intro.identity_signature.as_ref() else {
                return Err(VaultError::InvalidOperation(
                    "elevated roles require an identity-signed introduction".into(),
                )
                .into());
            };
            let payload = crate::vault::members::Introduction::identity_sign_payload_with_hybrid(
                intro.invite_id,
                intro.device_id,
                &intro.encryption_public_key,
                &intro.signing_public_key,
                intro.hybrid_encryption_public_key.as_deref(),
                &card.card.identity_signing_pubkey,
            );
            let vk_bytes: [u8; 32] = hex::decode(&card.card.identity_signing_pubkey)
                .map_err(|_| VaultError::Corrupt("contact pubkey hex".into()))?
                .try_into()
                .map_err(|_| VaultError::Corrupt("contact pubkey length".into()))?;
            let vk = signature::verifying_key_from_bytes(&vk_bytes)
                .map_err(|_| VaultError::Corrupt("contact pubkey invalid".into()))?;
            let sig_bytes = hex::decode(identity_sig)
                .map_err(|_| VaultError::Corrupt("identity signature hex".into()))?;
            let sig = ed25519_dalek::Signature::from_slice(&sig_bytes)
                .map_err(|_| VaultError::Corrupt("identity signature length".into()))?;
            signature::verify(&vk, &payload, &sig).map_err(|_| {
                VaultError::InvalidOperation(
                    "introduction identity signature does not match the contact card".into(),
                )
            })?;
            let key = self.0.peers().contacts_key()?;
            match crate::vault::contacts::contact_trust(
                &self.0.path,
                &key,
                &card.card.identity_signing_pubkey,
            ) {
                Some(crate::vault::contacts::ContactTrust::Verified) => {}
                _ => {
                    return Err(VaultError::InvalidOperation(
                        "elevated roles require a verified contact (run the Level 2 code check first)"
                            .into(),
                    )
                    .into());
                }
            }
        }
        let invite = crate::vault::members::consume_pending_invite(
            &self.0.path,
            intro.invite_id,
            &intro.secret,
        )?;

        // Enroll the joiner's device: the registry gates signatures, the
        // member record gates roles. (Key hex was parsed in the peek
        // phase — S1a-8 review.)
        self.0.device_manager.registry.enroll_with_hybrid_id(
            intro.device_id,
            intro.display_name.clone(),
            enc_bytes,
            sig_bytes,
            hybrid_enc_bytes.as_deref(),
            Some(self.0.device_id),
        )?;
        self.0.sync_registry_from_device_manager();
        self.0.device_manager.auto_save_result()?;

        // Wrap the Root Key to the joiner's device key (their transport
        // seat: read until the approval ships this keywrap).
        // S3-7b: skipped for non-admin joiners on team-shape vaults —
        // their unlock path is identity seed + space.wrap (minted
        // below); the Root Key must never reach a member device.
        // F9: an elevated joiner (Owner/Admin) on a flipped vault takes
        // the admin unlock path, so they DO get the keywrap — the flip
        // keeps keys from members, not from admins. The keywrap and the
        // member row ship in the same approval commit, so a crash before
        // the commit strands nothing (the intro stays pending).
        let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);
        if !flipped || elevated {
            let root = self.0.unlocked().root()?;
            let recipient = x25519_dalek::PublicKey::from(enc_bytes);
            super::keywrap::write_device_keywrap(
                &self.0.path,
                intro.device_id,
                root,
                &recipient,
                hybrid_enc_bytes.as_deref(),
            )?;
        }

        // Member record + binding, admin-authored, role from the invite.
        // Approval IS the trust act (Level 3 replaces the code check).
        // The joiner's contact card pubkey is recorded as their identity
        // signing key (S1a-4: rotation visibility keys off this field).
        // S1a-5 reset invites bind the EXISTING successor row: display
        // name and role are admin-fixed at reset time (the introduction
        // cannot rename the member), the fresh identity comes from the
        // introduction's card, and trust stays at Channel — the reset
        // dial state until re-verification (elevated roles re-verified
        // at the gate above).
        let identity_pub = intro
            .contact_card
            .as_ref()
            .map(|c| c.card.identity_signing_pubkey.clone());
        // P1: the X25519 wrap pubkey rides the signed v2 card payload.
        // Verify the card before recording either key — a forged card
        // must not seed the member's wrap identity (fail-closed).
        let (identity_wrap, identity_hybrid_wrap) = match intro.contact_card.as_ref() {
            Some(card) => {
                card.verify()?;
                let wrap = card.card.identity_wrap_pubkey.trim();
                let classic_wrap = if wrap.is_empty() {
                    None
                } else {
                    // A malformed wrap pubkey would brick every later
                    // collection re-key; refuse the card here.
                    crate::vault::collections::wrap_pubkey_bytes(wrap)?;
                    Some(wrap.to_string())
                };
                let hybrid_wrap = match card
                    .card
                    .identity_hybrid_wrap_pubkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(h) => {
                        super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(|| {
                            VaultError::Corrupt("contact hybrid wrap pubkey invalid".into())
                        })?;
                        Some(h.to_string())
                    }
                    None => None,
                };
                (classic_wrap, hybrid_wrap)
            }
            None => (None, None),
        };
        if let Ok(mut ratchet) =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(&self.0.path)
        {
            let mut changed = false;
            if hybrid_enc_bytes.is_some() {
                changed |= ratchet.mark_has_hybrid();
                changed |= ratchet.record_hybrid_device(intro.device_id);
            }
            if changed {
                let _ = ratchet.save(&self.0.path);
            }
        }
        let member = if let Some(target) = invite.target_member {
            // Successor-row health was validated in the peek phase
            // (S1a-8 review) — refusal there leaves the invite
            // retryable. Here: only the writes.
            let mut row = crate::vault::members::member_file_by_id(&self.0.path, target)
                .ok_or_else(|| {
                    VaultError::InvalidOperation(
                        "reset invite names a successor row that does not exist".into(),
                    )
                })?;
            if elevated {
                row.trust = crate::vault::members::TrustLevel::Verified;
            }
            row.identity_signing_pubkey = identity_pub;
            row.identity_signing_pubkey_previous = None;
            row.identity_rotation_signature = None;
            row.identity_rotated_at = None;
            row.identity_wrap_pubkey = identity_wrap;
            row.identity_hybrid_wrap_pubkey = identity_hybrid_wrap.clone();
            let path = self
                .0
                .path
                .join(crate::vault::members::MEMBERS_DIR)
                .join(format!("{}.json", row.id));
            super::write_vault_file(
                &path,
                serde_json::to_string_pretty(&row).unwrap().as_bytes(),
            )
            .map_err(|e| {
                BaluardError::from(VaultError::Metadata(format!("write successor: {e}")))
            })?;
            row
        } else {
            let member = crate::vault::members::MemberFile {
                id: uuid::Uuid::new_v4(),
                display_name: intro.display_name.clone(),
                email: intro.email.clone(),
                role: invite.role,
                trust: crate::vault::members::TrustLevel::Verified,
                identity_signing_pubkey: identity_pub,
                identity_signing_pubkey_previous: None,
                identity_rotation_signature: None,
                identity_rotated_at: None,
                reset: None,
                removed: None,
                removed_reason: None,
                // P8c: the seat rides the record so offboarding can strike
                // it without asking anyone.
                transport_username: invite.transport_username.clone(),
                identity_wrap_pubkey: identity_wrap,
                identity_hybrid_wrap_pubkey: identity_hybrid_wrap.clone(),
                extra: Default::default(),
            };
            crate::vault::members::write_member(&self.0.path, &member)?;
            // Family-spaces section 5: a flagged invite seals the minor
            // record at approval, so the child joins already flagged.
            // Admin-device only (the root-derived record key); a
            // failure fails the approval rather than joining unflagged.
            if invite.minor {
                crate::vault::family::write_minor_record(
                    &self.0.path,
                    self.0.unlocked().root()?,
                    &member.id,
                    true,
                )?;
            }
            member
        };
        crate::vault::members::write_device_binding(
            &self.0.path,
            &crate::vault::members::DeviceBinding {
                device_id: intro.device_id,
                member_id: member.id,
                extra: Default::default(),
            },
        )?;
        // S3-7a: mint the member's space meta wrap when an SMK store
        // already exists (best-effort: prepare re-runs close any gap, so
        // a store failure must not fail the approval).
        if let Some(wrap_hex) = member.identity_wrap_pubkey.as_deref()
            && let Ok(smk) =
                crate::vault::space_meta::open_store(&self.0.path, self.0.unlocked().root()?)
        {
            // Best-effort by design: the store exists but a wrap
            // write failing must not fail the approval. status()
            // counts the gap and prepare closes it.
            let _ = crate::vault::space_meta::write_space_wrap(
                &self.0.path,
                &member.id,
                wrap_hex,
                &smk,
            );
        }
        // S3-4: apply the invite's embedded template grants. The invite
        // is the contract (resolved at mint time), so a template
        // deleted after minting changes nothing here. A collection that
        // no longer exists is skipped inert — a grant must fail toward
        // no access, never wedge the approval. Grants are applied AFTER
        // the member row landed, so each grant mints the per-member
        // key wrap (P1 groundwork) for the new member immediately.
        if let Some(template) = &invite.template {
            for spec in &template.grants {
                let collection_id = spec.collection_id;
                let expires_at = spec
                    .expires_in_days
                    .map(|days| crate::vault::templates::now_secs() + u64::from(days) * 86_400);
                let grant = crate::vault::collections::CollectionGrant {
                    target: crate::vault::collections::GrantTarget::Member { id: member.id },
                    access: spec.access,
                    expires_at,
                };
                if let Err(e) = crate::vault::collections::upsert_grant(
                    &self.0.path,
                    self.0.unlocked().sgk()?,
                    &collection_id,
                    grant,
                ) {
                    eprintln!("warning: template grant skipped: {e}");
                }
            }
        }
        // S1b-1: activity log (best-effort).
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::MemberJoined,
            format!(
                "member \"{}\" joined as {}",
                member.display_name,
                match member.role {
                    crate::vault::members::MemberRole::Owner => "owner",
                    crate::vault::members::MemberRole::Admin => "admin",
                    crate::vault::members::MemberRole::Editor => "editor",
                    crate::vault::members::MemberRole::Viewer => "viewer",
                }
            ),
        );
        Ok(member.id)
    }

    /// S1b-1: emit a share event (best-effort — never fails the parent
    /// operation).
    /// Member-email wave: the admin corrects a member's self-declared
    /// email. The field is delta-frozen after approval, so this admin
    /// route is the ONLY writer; the email stays strictly decorative.
    pub fn members_set_email(
        &mut self,
        member_id: Uuid,
        email: Option<&str>,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.as_view().assert_can_manage_members()?;
        let email = crate::vault::members::normalize_email(email)?;
        let mut row = crate::vault::members::member_file_by_id(&self.0.path, member_id)
            .ok_or_else(|| {
                BaluardError::from(VaultError::NotFound(
                    "that member row does not exist".into(),
                ))
            })?;
        if row.email == email {
            return Ok(());
        }
        row.email = email;
        let path = self
            .0
            .path
            .join(crate::vault::members::MEMBERS_DIR)
            .join(format!("{}.json", row.id));
        crate::vault::write_vault_file(
            &path,
            serde_json::to_string_pretty(&row).unwrap().as_bytes(),
        )?;
        self.as_view().emit_share_event(
            crate::vault::events::ShareEventKind::MemberEmailChanged,
            format!("{}'s email was updated", row.display_name),
        );
        Ok(())
    }
}

impl<'a> SpaceAccessView<'a> {
    pub fn assert_can_manage_members(&self) -> Result<(), BaluardError> {
        // Legacy vault (no member directory): the founder manages.
        if !self
            .0
            .path
            .join(crate::vault::members::MEMBERS_DIR)
            .exists()
        {
            return Ok(());
        }
        // Strict vault: the device's OWN binding decides. Unbound =
        // pending joiner = refused (fail closed; the review round on
        // S1a-5 caught the None->legacy fallback admitting unbound
        // devices on strict vaults).
        match crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id) {
            Some(crate::vault::members::MemberRole::Owner)
            | Some(crate::vault::members::MemberRole::Admin) => Ok(()),
            Some(_) => Err(VaultError::InvalidOperation(
                "only the owner or an admin can manage members".into(),
            )
            .into()),
            None => {
                Err(VaultError::InvalidOperation("this device is not a vault member".into()).into())
            }
        }
    }

    /// Space policy (§6.5 invite_authority): after the manage floor, an
    /// Owners-only Space additionally requires the actor's member row to
    /// BE the Owner. Legacy founders (no member directory) pass — they
    /// ARE the owner. Reset invites bypass this by design: they are
    /// offboarding machinery, not membership growth.
    pub(crate) fn assert_invite_authority(&self) -> Result<(), BaluardError> {
        if self.0.get_settings()?.space_invite_authority
            != crate::vault::manifest::InviteAuthority::Owners
        {
            return Ok(());
        }
        match crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id) {
            Some(crate::vault::members::MemberRole::Owner) | None => Ok(()),
            _ => Err(BaluardError::from(VaultError::InvalidOperation(
                "this space only allows the owner to send invites".into(),
            ))),
        }
    }

    /// Sensitive-op quorum (§6.5 `quorum_admin_ops`, decided 2026-09-27).
    /// Threshold 1 (the default): one admin acts alone, pass. Above 1,
    /// the op must collect DISTINCT admin approvals — see
    /// `vault::approvals`. Only Owner/Admin devices participate; a
    /// legacy vault (no member directory) has a single admin by
    /// construction, so the gate passes there. Enforcement is
    /// local-only like every §6.5 knob (the keyless sync walker cannot
    /// read the encrypted threshold); the pending record itself is
    /// plaintext under `meta/approvals/` and rides the meta/** Admin
    /// sync row, so every admin device sees the ask on its next pull.
    pub(crate) fn quorum_gate(
        &self,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<(), BaluardError> {
        let required = self.0.get_settings()?.quorum_admin_ops.unwrap_or(1).max(1);
        self.run_approval_gate(kind, params, required).map(|_| ())
    }

    /// Gate variant that hands back the collected signatures, for ops
    /// whose authorization must outlive the consumed record (the
    /// ownership-contest record carries its approvals and re-verifies
    /// them at execution).
    pub(crate) fn quorum_gate_grant(
        &self,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<QuorumGrant, BaluardError> {
        let required = self.0.get_settings()?.quorum_admin_ops.unwrap_or(1).max(1);
        self.run_approval_gate(kind, params, required)
    }

    /// Fixed kit threshold (family-spaces section 7): 2 bounded by the
    /// live-admin count, so a sole guardian confirms alone (founding,
    /// every-guardian-gone) and a two-admin household needs both.
    /// Legacy personal vaults keep 1: the founder manages. The gate
    /// covers kit REPLACEMENT (enable-over) and disable; a first
    /// enable stays single-admin because family creation auto-enables.
    fn kit_gate(&self, kind: &str, params: &serde_json::Value) -> Result<(), BaluardError> {
        let members_dir = self.0.path.join(crate::vault::members::MEMBERS_DIR);
        let required = if !members_dir.exists() {
            1
        } else {
            // Strict roster: a damaged admin row must fail the gate, not
            // shrink the threshold to 1.
            crate::vault::members::list_members_strict(&self.0.path)?
                .iter()
                .filter(|m| {
                    m.reset.is_none()
                        && m.removed.is_none()
                        && matches!(
                            m.role,
                            crate::vault::members::MemberRole::Owner
                                | crate::vault::members::MemberRole::Admin
                        )
                })
                .count()
                .clamp(1, 2) as u8
        };
        self.run_approval_gate(kind, params, required).map(|_| ())
    }

    /// Shared ask/approve machinery. `required` is the threshold for
    /// this op class: the space knob for general admin ops, the fixed
    /// kit threshold for kit replacements and disable.
    fn run_approval_gate(
        &self,
        kind: &str,
        params: &serde_json::Value,
        required: u8,
    ) -> Result<QuorumGrant, BaluardError> {
        // Replay hardening: the ask digest folds in a fingerprint of the
        // state the op will mutate, so an executed op's harvested
        // signatures die with the prestate — a restored record + deleted
        // tombstone cannot re-approve an ask whose prestate moved.
        let gate_params = match self.approval_prestate(kind, params) {
            Some(pre) => {
                let mut gp = params.clone();
                gp["__prestate"] = pre;
                gp
            }
            None => params.clone(),
        };
        let params = &gate_params;
        let gate_digest = self.gate_digest(kind, params);
        let now0 = crate::vault::collections::now_secs_pub();
        // The role gate runs at EVERY threshold: the required<=1 early
        // return used to skip it, which made root rotation (via the new
        // space.rotate_root surface) available to any unlocked session at
        // the default knob — a latent hole the surface exposed
        // (2026-10-01 fix-7 review). Legacy founder: no member directory
        // means the founding device is the admin by construction.
        if !self
            .0
            .path
            .join(crate::vault::members::MEMBERS_DIR)
            .exists()
        {
            if required <= 1 {
                crate::vault::approvals::consume_matching(&self.0.path, kind, params)?;
            }
            return Ok(QuorumGrant {
                entries: Vec::new(),
                params_digest: gate_digest,
                nonce: String::new(),
                ask_initiated_at: now0,
            });
        }
        let is_admin = matches!(
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
            Some(crate::vault::members::MemberRole::Owner)
                | Some(crate::vault::members::MemberRole::Admin)
        );
        if !is_admin {
            return Err(
                VaultError::InvalidOperation("only admins can approve this change".into()).into(),
            );
        }
        if required <= 1 {
            // The knob dropped below the ask: nothing stays pending.
            // The grant still carries a fresh nonce and the gate digest,
            // so downstream durable records (the ownership contest) are
            // distinguishable per arm even with no signatures inside.
            crate::vault::approvals::consume_matching(&self.0.path, kind, params)?;
            let mut nb = [0u8; 16];
            getrandom::fill(&mut nb).expect("os entropy");
            return Ok(QuorumGrant {
                entries: Vec::new(),
                params_digest: gate_digest,
                nonce: hex::encode(nb),
                ask_initiated_at: now0,
            });
        }
        let Some(member_id) =
            crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
        else {
            return Err(
                VaultError::InvalidOperation("only admins can approve this change".into()).into(),
            );
        };
        // The approval is signed with the member identity key, so a
        // hand-written record cannot forge it (post-commit review
        // round): the gate counts only entries whose signature
        // verifies against the approver's member row.
        let digest = gate_digest;
        let now = crate::vault::collections::now_secs_pub();
        let existing = crate::vault::approvals::list_pending(&self.0.path)
            .into_iter()
            .find(|p| p.kind == kind && p.params_digest == digest);
        let prior_entries = existing
            .as_ref()
            .map(|op| op.approvals.clone())
            .unwrap_or_default();
        let (ask_time, stale) = match existing.as_ref() {
            Some(op) if crate::vault::approvals::ask_is_stale(op.initiated_at, now) => (now, true),
            Some(op) => (op.initiated_at, false),
            None => (now, false),
        };
        // The ask's nonce binds every signature to one concrete record:
        // confirming signs the record's own nonce; a fresh (or stale-
        // consumed) ask mints a new one, so a consumed record's harvested
        // signatures never verify against the re-raise.
        let ask_nonce = match existing.as_ref().filter(|_| !stale) {
            Some(op) => op.nonce.clone().unwrap_or_default(),
            None => {
                let mut b = [0u8; 16];
                getrandom::fill(&mut b).expect("os entropy");
                hex::encode(b)
            }
        };
        if stale {
            crate::vault::approvals::consume_matching(&self.0.path, kind, params)?;
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation(
                "this device cannot sign approvals; unlock with your identity".into(),
            )
        })?;
        let msg = crate::vault::approvals::approval_message(
            kind,
            &digest,
            self.0.vault_id,
            ask_time,
            &ask_nonce,
        );
        let sig = hex::encode(
            crate::crypto::signature::sign(identity.signing_key(), &msg)
                .map_err(BaluardError::Crypto)?
                .to_bytes(),
        );
        let entry = crate::vault::approvals::ApprovalEntry {
            member: member_id,
            sig,
        };
        let verify_entry = crate::vault::approvals::EntryVerifier {
            nonce: ask_nonce.clone(),
            verify: Box::new(
                |candidate: &crate::vault::approvals::ApprovalEntry| -> bool {
                    let Some(row) =
                        crate::vault::members::member_file_by_id(&self.0.path, candidate.member)
                    else {
                        return false;
                    };
                    // Only live Owner/Admin rows count toward an admin quorum:
                    // a Viewer's yes or an evicted admin's old key never does.
                    if !matches!(
                        row.role,
                        crate::vault::members::MemberRole::Owner
                            | crate::vault::members::MemberRole::Admin
                    ) || row.reset.is_some()
                        || row.removed.is_some()
                    {
                        return false;
                    }
                    let Some(pub_hex) = row.identity_signing_pubkey.as_deref() else {
                        return false;
                    };
                    let (Ok(pk_bytes), Ok(sig_bytes)) =
                        (hex::decode(pub_hex), hex::decode(&candidate.sig))
                    else {
                        return false;
                    };
                    let (Ok(pk_arr), Ok(sig_arr)) = (
                        <[u8; 32]>::try_from(pk_bytes.as_slice()),
                        <[u8; 64]>::try_from(sig_bytes.as_slice()),
                    ) else {
                        return false;
                    };
                    let Ok(pk) = crate::crypto::signature::verifying_key_from_bytes(&pk_arr) else {
                        return false;
                    };
                    let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
                    crate::crypto::signature::verify(&pk, &msg, &sig).is_ok()
                },
            ),
        };
        if !(verify_entry.verify)(&entry) {
            return Err(VaultError::InvalidOperation(
                "this device's identity does not match its member record; unlock again before approving"
                    .into(),
            )
            .into());
        }
        let entry_sig_for_grant = entry.sig.clone();
        match crate::vault::approvals::present(
            &self.0.path,
            kind,
            params,
            entry,
            required,
            now,
            &verify_entry,
        )? {
            crate::vault::approvals::ApprovalOutcome::Approved => {
                let mut entries = prior_entries;
                entries.push(crate::vault::approvals::ApprovalEntry {
                    member: member_id,
                    sig: entry_sig_for_grant,
                });
                Ok(QuorumGrant {
                    entries,
                    params_digest: digest,
                    nonce: ask_nonce,
                    ask_initiated_at: ask_time,
                })
            }
            crate::vault::approvals::ApprovalOutcome::Pending => {
                Err(VaultError::InvalidOperation(format!(
                    "this change needs {required} admin approvals before it runs — ask another admin to confirm the same change"
                ))
                .into())
            }
            crate::vault::approvals::ApprovalOutcome::AlreadyApproved => {
                Err(VaultError::InvalidOperation(
                    "you already approved this change — a different admin must confirm it".into(),
                )
                .into())
            }
            crate::vault::approvals::ApprovalOutcome::Consumed => {
                Err(VaultError::InvalidOperation(
                    "this exact ask was already executed; raise a fresh one".into(),
                )
                .into())
            }
        }
    }

    /// The ask digest the gate stores: op params folded with the
    /// prestate fingerprint. Every site that must agree with a stored
    /// record's digest (supersession keep-digests, confirmer matching)
    /// goes through this, never raw op_digest.
    fn gate_digest(&self, kind: &str, params: &serde_json::Value) -> String {
        match self.approval_prestate(kind, params) {
            Some(pre) => {
                let mut gp = params.clone();
                gp["__prestate"] = pre;
                crate::vault::approvals::op_digest(kind, &gp)
            }
            None => crate::vault::approvals::op_digest(kind, params),
        }
    }

    /// Fingerprint of the state a gated op will mutate, folded into the
    /// ask digest. An executed op moves its own prestate, so the
    /// harvested signatures on its consumed record can never re-approve
    /// it — the restored-record replay dies on the digest mismatch.
    /// Kinds without a meaningful prestate return None and keep the
    /// params-only digest.
    pub(crate) fn approval_prestate(
        &self,
        kind: &str,
        params: &serde_json::Value,
    ) -> Option<serde_json::Value> {
        let member_state = |id: &Uuid| -> Option<serde_json::Value> {
            crate::vault::members::member_file_by_id(&self.0.path, *id).map(|row| {
                serde_json::json!({
                    "role": row.role,
                    "gone": row.reset.is_some() || row.removed.is_some(),
                    "identity_signing_pubkey": row.identity_signing_pubkey,
                    "identity_wrap_pubkey": row.identity_wrap_pubkey,
                })
            })
        };
        match kind {
            "member_role" | "member_reset" | "member_remove" => {
                let id = Uuid::parse_str(params.get("member_id")?.as_str()?).ok()?;
                Some(member_state(&id)?)
            }
            "transfer_ownership" => {
                let new_member_id = Uuid::parse_str(params.get("new_member_id")?.as_str()?).ok()?;
                Some(serde_json::json!({
                    "owner": crate::vault::members::owner_member_id(&self.0.path),
                    "target": member_state(&new_member_id)?,
                }))
            }
            "ownership_claim" => {
                let new_owner_id = Uuid::parse_str(params.get("new_owner_id")?.as_str()?).ok()?;
                Some(serde_json::json!({
                    "owner": crate::vault::members::owner_member_id(&self.0.path),
                    "target": member_state(&new_owner_id)?,
                }))
            }
            "device_revoke" => {
                // Binding-derived, synced-source only: the registry json
                // diverges across devices (the device-state.json dual
                // source), so a fleet fingerprint would make the two
                // admins compute different digests for the same ask.
                let dev = Uuid::parse_str(params.get("device_id")?.as_str()?).ok()?;
                let holder = crate::vault::members::member_id_for_device(&self.0.path, dev);
                let bound = holder
                    .and_then(|m| {
                        crate::vault::members::list_device_bindings(&self.0.path, m)
                            .into_iter()
                            .find(|b| b.device_id == dev)
                            .map(|_| m)
                    })
                    .and_then(|m| crate::vault::members::member_file_by_id(&self.0.path, m))
                    .map(|row| {
                        serde_json::json!({
                            "bound": true,
                            "gone": row.reset.is_some() || row.removed.is_some(),
                        })
                    })
                    .unwrap_or(serde_json::json!({"bound": false}));
                Some(serde_json::json!({ "device": bound }))
            }
            "rotate_root_key" => Some(serde_json::json!({
                "epoch": self.0.device_manager.current_epoch(),
            })),
            "quorum_lower" | "quorum_raise" => Some(serde_json::json!({
                "knob": self.0.get_settings().ok()?.quorum_admin_ops,
                "epoch": self.0.device_manager.current_epoch(),
            })),
            _ => None,
        }
    }

    /// Public gate for runtime callers (e.g. `space.migrate`).
    pub fn assert_op_quorum(
        &self,
        kind: &str,
        params: &serde_json::Value,
    ) -> Result<(), BaluardError> {
        self.quorum_gate(kind, params)
    }

    /// Pending sensitive-op asks, for the admin surface.
    pub fn pending_op_approvals(&self) -> Vec<crate::vault::approvals::PendingOp> {
        crate::vault::approvals::list_pending(&self.0.path)
    }

    /// Create or rotate the Space Recovery Kit (admin-only). Returns
    /// the 24-word phrase, which the caller must show exactly once and
    /// the owner stores offline (the physical safe).
    pub fn space_recovery_kit_enable(&self) -> Result<String, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Self::assert_kit_admin(&self.0.path, self.0.device_id)?;
        // Enable-over (a kit already exists) replaces the household's
        // only offline backstop: the fixed kit threshold applies. The
        // created_at binding pins the ask to the exact kit being
        // replaced, so an approval cannot be replayed onto a different
        // kit. A first enable is ungated (family creation enables).
        if let Some(kit) = crate::vault::recovery_kit::load_kit(&self.0.path)? {
            self.kit_gate(
                "kit.replace",
                &serde_json::json!({ "created_at": kit.created_at }),
            )?;
        }
        let phrase = crate::vault::recovery_kit::enable_kit(
            &self.0.path,
            self.0.unlocked().root()?,
            self.0.vault_id,
        )?;
        // One phrase per vault (review S5): the replaced kit's new phrase
        // must also re-key meta/recovery.json, or the old ceremony phrase
        // would still verify there while opening nothing.
        Self::rewrap_recovery_json_with(&self.0.path, self.0.unlocked().root()?, &phrase)?;
        Ok(phrase)
    }

    /// Re-wrap meta/recovery.json (and its stored wrap pubkey) under a
    /// new phrase, mirroring creation's Step 7 shape. Snapshot-and-restore
    /// on failure so the escrow never lands half-rotated.
    fn rewrap_recovery_json_with(
        vault_path: &Path,
        root_key: &crate::keys::hierarchy::RootKey,
        phrase: &str,
    ) -> Result<(), BaluardError> {
        let recovery_json_path = vault_path.join("meta/recovery.json");
        if !recovery_json_path.exists() {
            return Ok(());
        }
        let old = std::fs::read(&recovery_json_path)?;
        let parsed = crate::recovery::RecoveryPhrase::from_phrase(phrase)
            .map_err(|e| VaultError::Metadata(format!("invalid recovery phrase: {e}")))?;
        let recovery_x25519_secret = parsed.derive_classic_x25519_secret();
        // PublicKey::from resolves a trait bound on &StaticSecret (same
        // shape as rotate_recovery_phrase).
        let recovery_x25519_public = x25519_dalek::PublicKey::from(&recovery_x25519_secret);
        let (_rec_hybrid_sk, rec_hybrid_pub) = parsed.derive_hybrid_keypair();
        let wrapped = crate::crypto::hpke_wrap::wrap_for_recipient(
            root_key.as_bytes(),
            &recovery_x25519_public,
            Some(&rec_hybrid_pub),
            "recovery-keywrap",
        )?;
        let recovery_data = serde_json::json!({
            "ephemeral_public": hex::encode(&wrapped.ephemeral_public),
            "encrypted_key": hex::encode(&wrapped.encrypted_key),
            "tag": hex::encode(wrapped.tag),
            "suite": wrapped.suite_name(),
            "recovery_x25519_pubkey": hex::encode(recovery_x25519_public.as_bytes()),
            "recovery_hybrid_pubkey": hex::encode(&rec_hybrid_pub),
            "rotated_at": crate::vault::collections::now_secs_pub(),
        });
        if let Err(e) = super::write_vault_file(
            &recovery_json_path,
            serde_json::to_string_pretty(&recovery_data)
                .unwrap()
                .as_bytes(),
        ) {
            let _ = super::write_vault_file(&recovery_json_path, &old);
            return Err(e.into());
        }
        Ok(())
    }

    /// Remove the kit (admin-only). Returns whether a kit existed.
    pub fn space_recovery_kit_disable(&self) -> Result<bool, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Self::assert_kit_admin(&self.0.path, self.0.device_id)?;
        // Removing the backstop needs the fixed kit threshold; a
        // disable with no kit stays an idempotent no-op. The ask binds
        // to the kit's created_at so replacing a kit supersedes any
        // pending disable ask against the predecessor.
        if let Some(kit) = crate::vault::recovery_kit::load_kit(&self.0.path)? {
            self.kit_gate(
                "kit.disable",
                &serde_json::json!({ "created_at": kit.created_at }),
            )?;
        }
        crate::vault::recovery_kit::disable_kit(&self.0.path)
    }

    /// Whether a kit is set up (admin-only; the file's existence is
    /// already locally readable, so this gates nothing secret).
    pub fn space_recovery_kit_status(&self) -> Result<bool, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Self::assert_kit_admin(&self.0.path, self.0.device_id)?;
        crate::vault::recovery_kit::kit_exists(&self.0.path)
    }

    /// Owner/Admin gate shared by the kit surfaces, with the legacy
    /// no-member-directory founder equivalence (same shape as the
    /// policies gate so every Space-settings surface reads alike).
    pub(crate) fn assert_kit_admin(vault_path: &Path, device_id: Uuid) -> Result<(), BaluardError> {
        let members_dir = vault_path.join(crate::vault::members::MEMBERS_DIR);
        let allowed = if !members_dir.exists() {
            true // legacy personal vault: the founder manages
        } else {
            matches!(
                crate::vault::members::member_role_for_device(vault_path, device_id),
                Some(crate::vault::members::MemberRole::Owner)
                    | Some(crate::vault::members::MemberRole::Admin)
            )
        };
        if !allowed {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "Only the owner or an admin can manage the recovery kit.".into(),
            )));
        }
        Ok(())
    }

    // ── Family: the sealed minor flag (ADR 0086 §5) ─────────

    /// Read the minor flag back (admin surface; absence = false). A
    /// damaged record errors instead of silently clearing the flag.
    pub fn member_minor_status(&self, member_id: Uuid) -> Result<bool, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if !crate::vault::space::is_family(&self.0.path) {
            return Err(VaultError::InvalidOperation(
                "the minor flag exists only on family vaults".into(),
            )
            .into());
        }
        self.assert_can_manage_members()?;
        crate::vault::family::read_minor_record(&self.0.path, self.0.unlocked().root()?, &member_id)
    }

    /// Recover a lost admin device with the kit phrase: unwrap the Root
    /// Key, verify both canaries, enroll a fresh device, and bind it to
    /// the live Owner member row. Never resets the device registry (the
    /// multi-device roster is what peers verify signatures against).
    /// Path-only BY DESIGN: a fresh clone of a multi-device Space cannot
    /// open() a handle (no local keystore to resolve the device keywrap
    /// against), so the ceremony must never require one. Family-spaces
    /// §7: the password parameter is the recoverer's OWN new master
    /// password (it becomes this device's member unlock; the founding
    /// password is never demanded), and the ceremony always ends in a
    /// fresh member row — Owner when no live admin row exists,
    /// otherwise Admin beside the survivor. The fresh row is unflagged
    /// by construction: possession of the phrase IS the orphan escape,
    /// so a recovered former minor acts as an adult. Legacy personal
    /// vaults (no member directory) keep refusing: there is no row to
    /// bind and the kit targets shared vaults.
    pub fn recover_device_with_kit(
        vault_path: &Path,
        phrase: &str,
        password: &str,
        device_name: &str,
    ) -> Result<Uuid, BaluardError> {
        if device_name.contains(['\n', '\r']) {
            return Err(VaultError::InvalidOperation(
                "device name must not contain newlines".into(),
            )
            .into());
        }
        // The chosen password becomes this device's master password, so
        // it carries the same floor as creation — a weak one would make
        // the recovered device the vault's weakest door.
        if password.chars().count() < 8 {
            return Err(VaultError::InvalidOperation(
                "password must be at least 8 characters".into(),
            )
            .into());
        }
        // In-place recovery (review B1): this device's local unlock is
        // REPLACED, not refused — the main story is forgetting the
        // password on the laptop in hand. File-mode keys are backed up
        // to .bak.<ts> (never deleted) before the new ones land, and the
        // OS-keystore entries are mirrored the same way creation writes
        // them, because unlock consults the keystore BEFORE the sealed
        // file — without the mirror a keystore-mode host would keep
        // unlocking with the stale keys and ignore the recovery.
        if !crate::vault::recovery_kit::kit_exists(vault_path)? {
            return Err(VaultError::InvalidOperation(
                "No recovery kit is set up for this vault.".into(),
            )
            .into());
        }
        let vault_id = VaultHandle::vault_id_for_path(vault_path)?;
        let root = crate::vault::recovery_kit::recover_root_from_kit(vault_path, vault_id, phrase)
            .map_err(|e| {
                // Corrupt-kit and parse problems carry their own precise
                // message; only the unwrap failure means "wrong words"
                // (review S9).
                match &e {
                    BaluardError::Vault(VaultError::Corrupt(_) | VaultError::Metadata(_)) => e,
                    _ => BaluardError::from(VaultError::InvalidOperation(
                        "That recovery phrase does not open this vault's recovery kit.".into(),
                    )),
                }
            })?;
        // Root canary: the recovered key must be THIS vault's key. The
        // kit targets vaults that carry the canary (creation writes it);
        // a vault without one is out of the kit's scope.
        let canary_data = std::fs::read(vault_path.join("meta/rk-canary.enc")).map_err(|_| {
            BaluardError::from(VaultError::InvalidOperation(
                "This vault has no root canary; the recovery kit cannot verify it.".into(),
            ))
        })?;
        crate::vault::canary::verify_rk_canary(&root, &canary_data).map_err(|_| {
            BaluardError::from(VaultError::InvalidOperation(
                "The recovered key does not match this vault.".into(),
            ))
        })?;

        let kdf_raw = std::fs::read_to_string(vault_path.join("meta/kdf-params.json"))
            .map_err(|e| VaultError::Metadata(format!("kdf params: {e}")))?;
        let kdf_params = crate::crypto::kdf::parse_kdf_params(&kdf_raw)?;
        // The supplied password is the recoverer's OWN new master
        // password: it seeds this device's member unlock (per-device
        // canary), never the founding credential. Phrase-only by design.
        let kek = Zeroizing::new(crate::crypto::kdf::derive_kek(password, &kdf_params)?);
        let session_key = crate::crypto::hkdf_derive::derive_session_key(&kek)?;
        let kek_canary = crate::vault::canary::create_kek_canary(&session_key, vault_id)?;

        // Resolve the fresh row's role BEFORE any disk mutation: a
        // failure here must not strand a half-written keystore that
        // trips the brick guard on retry. Solo takeover: a vault with
        // exactly one live admin row (a personal vault whose founder
        // forgot the password, or a single-guardian Space) hands full
        // ownership to the recoverer and tombstones the founder with the
        // reset-successor marker — the same human, a new device. Multi-
        // admin vaults keep the survivor rule: Owner only when every
        // guardian is gone, otherwise Admin beside the survivor. Legacy
        // personal vaults (no member directory) refuse.
        if !vault_path.join(crate::vault::members::MEMBERS_DIR).exists() {
            return Err(VaultError::InvalidOperation(
                "kit recovery needs a vault with members (shared vaults); this vault has none"
                    .into(),
            )
            .into());
        }
        let live_rows: Vec<_> = crate::vault::members::list_members(vault_path)?
            .into_iter()
            .filter(|m| m.removed.is_none() && m.reset.is_none())
            .collect();
        let live_admins: Vec<_> = live_rows
            .iter()
            .filter(|m| {
                matches!(
                    m.role,
                    crate::vault::members::MemberRole::Owner
                        | crate::vault::members::MemberRole::Admin
                )
            })
            .cloned()
            .collect();
        // Solo takeover requires the recovering human to be the ONLY
        // live row (review S4): a Space whose single surviving guardian
        // is someone else must not hand ownership to whoever holds the
        // kit phrase — that recoverer rejoins as Admin beside the
        // survivor instead.
        let solo_takeover = live_admins.len() == 1 && live_rows.len() == 1;
        let role = if live_admins.is_empty() || solo_takeover {
            crate::vault::members::MemberRole::Owner
        } else {
            crate::vault::members::MemberRole::Admin
        };
        let new_member = crate::vault::members::MemberFile {
            id: Uuid::new_v4(),
            display_name: device_name.to_string(),
            email: None,
            role,
            trust: crate::vault::members::TrustLevel::Channel,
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
        };

        // Fresh device identity (mirrors create_introduction). The KEK
        // derives from the VAULT-level KDF params with no fresh salt —
        // this device unlocks through the admin path like any other
        // admin device.
        let (x25519_secret, x25519_public) = crate::crypto::hpke_wrap::generate_x25519_keypair();
        let (ed25519_signing, ed25519_verifying) =
            crate::crypto::signature::generate_ed25519_keypair();
        let mut hybrid_raw = [0u8; 32];
        getrandom::fill(&mut hybrid_raw)
            .map_err(|e| VaultError::Metadata(format!("OS RNG unavailable: {e}")))?;
        let hybrid_seed = zeroize::Zeroizing::new(hybrid_raw);
        hybrid_raw.zeroize();
        let hybrid_public = crate::crypto::hpke_wrap::hybrid_public_from_seed(&hybrid_seed)?;
        let device_id = Uuid::new_v4();
        let devkey_seal = Zeroizing::new(crate::crypto::hkdf_derive::derive_devkey_seal_key(&kek)?);

        let mut xb = x25519_secret.to_bytes();
        let mut eb = ed25519_signing.to_bytes();
        let inner = super::device_privkey::privkey_json_zeroized(device_id, &xb, &eb, &hybrid_seed);
        zeroize::Zeroize::zeroize(&mut xb);
        zeroize::Zeroize::zeroize(&mut eb);

        // The kit phrase's Ed25519 half, sealed device-local: this
        // device signs its FIRST commit with it so peers can verify via
        // the kit file's verifier key (the device key is not in any
        // roster yet). The engine prefers this signer while the file
        // exists and drops it after the first successful push.
        let kit_phrase = crate::recovery::RecoveryPhrase::from_phrase(phrase)
            .map_err(|e| VaultError::InvalidOperation(format!("invalid recovery phrase: {e}")))?;
        let kit_signer = crate::vault::recovery_kit::kit_signing_key(&kit_phrase);
        let mut signer_bytes = kit_signer.to_bytes();
        let mut rs_value = serde_json::json!({
            "ed25519_private": hex::encode(signer_bytes),
        });
        zeroize::Zeroize::zeroize(&mut signer_bytes);
        // Zeroizing on the String: every error return between here and
        // the successful seal wipes it, unlike the bare String this
        // replaces (zeroized only on the success path).
        let rs = Zeroizing::new(rs_value.to_string());
        super::device_privkey::zeroize_json_strings(&mut rs_value);

        // Identity continuity (review S3): creation escrows the identity
        // seed to the phrase's recovery pubkey precisely so phrase
        // recovery restores it. Without this, the recovered device has
        // no identity and cannot read collection grant wraps addressed
        // to the founder identity — shared folders break on a solo
        // vault. Best-effort: vaults without an escrow keep the old
        // behavior (identity None).
        let restored_identity = (|| {
            let escrow_raw =
                std::fs::read_to_string(vault_path.join("meta/identity-escrow.json")).ok()?;
            let escrow: serde_json::Value = serde_json::from_str(&escrow_raw).ok()?;
            let suite = hpke_wrap::validate_suite_json_value(escrow.get("suite")).ok()?;
            let eph = hex::decode(escrow["ephemeral_public"].as_str()?).ok()?;
            let ct = hex::decode(escrow["encrypted_key"].as_str()?).ok()?;
            let tag_hex = hex::decode(escrow["tag"].as_str()?).ok()?;
            if tag_hex.len() != 16 {
                return None;
            }
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&tag_hex);
            let rec_secret = kit_phrase.derive_classic_x25519_secret();
            let (rec_hybrid_sk, _) = kit_phrase.derive_hybrid_keypair();
            let seed = hpke_wrap::unwrap_for_recipient(
                suite,
                &eph,
                &ct,
                &tag,
                &rec_secret,
                Some(&rec_hybrid_sk[..]),
                "identity-escrow",
            )
            .ok()?;
            if seed.len() != 32 {
                return None;
            }
            let mut seed_arr = [0u8; 32];
            seed_arr.copy_from_slice(&seed);
            Some(crate::vault::identity::IdentityKeys::from_seed(&seed_arr))
        })();
        // The row's identity pubkey stays None (creation's founder-row
        // precedent): peers would verify this row's commits against the
        // identity key while the first commit still signs with the kit
        // signer — publication happens via the normal rotation flow.
        let identity_seed_sealed = match &restored_identity {
            Some(keys) => crate::vault::identity::seal_identity(&devkey_seal, keys)
                .map(hex::encode)
                .ok(),
            None => None,
        };

        // Keywrap carrying the recovered Root Key (the same shape the
        // rotation staging and approve_join write; the admin unlock tail
        // unwraps it under root-key-keywrap).
        let keywrap = crate::vault::keywrap::build_device_keywrap_json(
            None,
            device_id,
            &root,
            &x25519_public,
            Some(&hybrid_public),
        )?;

        // Registry entry so the device's commits verify against the roster.
        let mut dm = crate::device_manager::DeviceManager::load_from_vault(vault_path)?;
        dm.registry.enroll_with_hybrid_id(
            device_id,
            device_name.to_string(),
            *x25519_public.as_bytes(),
            crate::crypto::signature::verifying_key_bytes(&ed25519_verifying),
            Some(&hybrid_public),
            None,
        )?;
        if let Ok(mut ratchet) =
            crate::vault::pq_ratchet::PqRatchetState::load_or_default(vault_path)
        {
            ratchet.mark_has_hybrid();
            ratchet.record_hybrid_device(device_id);
            let _ = ratchet.save(vault_path);
        }

        let unlock = crate::vault::members::MemberUnlock {
            device_id,
            kdf_params,
            kek_canary: hex::encode(&kek_canary),
            identity_seed_sealed,
        };
        let unlock_json = serde_json::to_string_pretty(&unlock).unwrap();

        // Write phase (review B2): everything fallible above already ran
        // in memory. The commit marker is the device-privkey file, LAST,
        // so a crash mid-sequence leaves a retryable vault instead of a
        // bricked one. The journal restores overwritten files and deletes
        // created ones on any error.
        let mut created: Vec<std::path::PathBuf> = Vec::new();
        let mut overwrites: Vec<(std::path::PathBuf, Vec<u8>)> = Vec::new();
        let mut renamed: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        let journal_create = |created: &mut Vec<std::path::PathBuf>, p: &std::path::Path| {
            if !p.exists() {
                created.push(p.to_path_buf());
            }
        };
        let journal_overwrite = |overwrites: &mut Vec<(std::path::PathBuf, Vec<u8>)>,
                                 p: &std::path::Path| {
            if let Ok(old) = std::fs::read(p) {
                overwrites.push((p.to_path_buf(), old));
            }
        };
        let rollback =
            |created: &[std::path::PathBuf],
             overwrites: &[(std::path::PathBuf, Vec<u8>)],
             renamed: &[(std::path::PathBuf, std::path::PathBuf)]| {
                for (path, old) in overwrites.iter().rev() {
                    let _ = super::write_vault_file(path, old);
                }
                for path in created {
                    let _ = std::fs::remove_file(path);
                }
                for (original, backup) in renamed.iter().rev() {
                    let _ = std::fs::rename(backup, original);
                }
            };

        let new_member_path = vault_path
            .join(crate::vault::members::MEMBERS_DIR)
            .join(format!("{}.json", new_member.id));
        journal_create(&mut created, &new_member_path);
        if let Err(e) = crate::vault::members::write_member(vault_path, &new_member) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }

        let keywrap_path = vault_path.join(format!("meta/keywrap/{device_id}.json"));
        journal_create(&mut created, &keywrap_path);
        if let Err(e) = super::write_vault_file(
            &keywrap_path,
            serde_json::to_string_pretty(&keywrap).unwrap().as_bytes(),
        ) {
            rollback(&created, &overwrites, &renamed);
            return Err(e.into());
        }

        let binding_path = vault_path
            .join(crate::vault::members::MEMBERS_DIR)
            .join(new_member.id.to_string())
            .join("devices")
            .join(format!("{}.json", device_id));
        journal_create(&mut created, &binding_path);
        if let Err(e) = crate::vault::members::write_device_binding(
            vault_path,
            &crate::vault::members::DeviceBinding {
                device_id,
                member_id: new_member.id,
                extra: Default::default(),
            },
        ) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }

        // Device state (registry the roster reads): snapshot both the
        // combined and legacy layouts, whichever save touches.
        let state_path = vault_path.join("meta/device-state.json");
        let legacy_devices_path = vault_path.join("meta/devices.json");
        journal_overwrite(&mut overwrites, &state_path);
        journal_overwrite(&mut overwrites, &legacy_devices_path);
        if let Err(e) = dm.save_to_vault() {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }

        // Device-local member unlock: this device unlocks with the
        // recoverer's own password through the member path.
        let unlock_path = vault_path.join("meta/member-unlock.json");
        journal_overwrite(&mut overwrites, &unlock_path);
        if let Err(e) = super::write_vault_file(&unlock_path, unlock_json.as_bytes()) {
            rollback(&created, &overwrites, &renamed);
            return Err(e.into());
        }

        let signer_path = vault_path.join("meta/recovery-signer.key");
        journal_overwrite(&mut overwrites, &signer_path);
        if let Err(e) = crate::vault::device_privkey::seal_file(
            &signer_path,
            &rs,
            &devkey_seal,
            Some(device_id),
        ) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }
        drop(rs);

        // Solo takeover tombstones the founder AFTER the successor row
        // exists: a crash between them leaves two live owners (safe) —
        // the reverse order would leave zero (bricked).
        if solo_takeover {
            let founder_path = vault_path
                .join(crate::vault::members::MEMBERS_DIR)
                .join(format!("{}.json", live_admins[0].id));
            journal_overwrite(&mut overwrites, &founder_path);
            let mut founder = live_admins[0].clone();
            founder.reset = Some(crate::vault::members::MemberReset {
                successor: new_member.id,
                at: crate::vault::collections::now_secs_pub(),
            });
            if let Err(e) = crate::vault::members::write_member(vault_path, &founder) {
                rollback(&created, &overwrites, &renamed);
                return Err(e);
            }
        }
        let min_ver_path = vault_path.join(super::min_version::MIN_CLIENT_VERSION_FILE);
        journal_overwrite(&mut overwrites, &min_ver_path);
        if let Err(e) = super::min_version::resign_if_signer_not_live_admin(
            vault_path,
            device_id,
            &ed25519_signing,
        ) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }

        // Mirror creation's OS-keystore entries so keystore-mode hosts
        // resolve the NEW keys (unlock reads the keystore before the
        // sealed file). The id-scoped entries cannot be deleted
        // (keystore has no remove), but they are inert once the vault
        // files are restored.
        if cfg!(any(target_os = "android", target_os = "ios"))
            && let Some(keystore) = crate::vault::creation::get_global_keystore()
        {
            let id_str = device_id.to_string();
            let privkey_json = serde_json::json!({
                "device_id": id_str,
                "x25519_private": hex::encode(x25519_secret.to_bytes()),
                "ed25519_private": hex::encode(ed25519_signing.to_bytes()),
            });
            let mut json_bytes = serde_json::to_vec(&privkey_json).unwrap_or_default();
            let store_result = (|| -> Result<(), BaluardError> {
                keystore.store_secret(&id_str, &json_bytes)?;
                keystore.store_secret(&format!("device:{id_str}"), &json_bytes)?;
                keystore.store_secret("device_x25519_secret", &x25519_secret.to_bytes())?;
                keystore.store_secret("device_ed25519_signing", &ed25519_signing.to_bytes())?;
                Ok(())
            })();
            if let Err(e) = store_result {
                // BL0126: the mirror is an unlock fast path, not a
                // source of truth — the sealed files below carry the
                // same keys. A broken keyring (headless host, locked
                // session) must not abort recovery; skip the mirror
                // and let unlock fall back to the sealed file.
                eprintln!(
                    "warning: OS keystore unavailable ({e}); recovery continues with the sealed key files"
                );
            }
            json_bytes.zeroize();
        }

        // Commit marker: the new device keys land LAST. Existing file-mode
        // keys are renamed aside (never deleted) and kept out of git via
        // the vault .gitignore.
        let privkey_path = vault_path.join("meta/device-privkey.json");
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let gitignore_path = vault_path.join(".gitignore");
        let bak_suffix = format!(".bak.{ts}");
        let mut backup_renames: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        for original in ["meta/device-privkey.json", "meta/device-id"] {
            let p = vault_path.join(original);
            if p.exists() {
                let backup = vault_path.join(format!("{original}{bak_suffix}"));
                if std::fs::rename(&p, &backup).is_ok() {
                    backup_renames.push((p.clone(), backup));
                }
            }
        }
        renamed.extend(backup_renames.iter().cloned());
        let gitignore_old = std::fs::read_to_string(&gitignore_path).ok();
        let ensure_gitignore = |content: Option<&str>| -> bool {
            match content {
                Some(text) if text.contains("meta/*.bak.*") => true,
                Some(text) => {
                    let updated = format!("{text}meta/*.bak.*\n");
                    super::write_vault_file(&gitignore_path, updated.as_bytes()).is_ok()
                }
                None => true,
            }
        };
        if !ensure_gitignore(gitignore_old.as_deref()) {
            rollback(&created, &overwrites, &renamed);
            return Err(VaultError::Metadata("write vault .gitignore".into()).into());
        }
        if let Err(e) = crate::vault::device_privkey::seal_file(
            &privkey_path,
            &inner,
            &devkey_seal,
            Some(device_id),
        ) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }
        drop(inner);
        if let Err(e) = crate::vault::device_privkey::write_device_id(vault_path, device_id) {
            rollback(&created, &overwrites, &renamed);
            return Err(e);
        }
        Ok(device_id)
    }

    /// Publish (or clear) the advisory org policies (S4-6). Owner/Admin
    /// gated with the legacy-founder equivalence; the file rides the
    /// meta/** Admin row, values validate fail-closed in the module.
    pub fn policies_set(
        &self,
        policies: serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let members_dir = self.0.path.join(crate::vault::members::MEMBERS_DIR);
        let allowed = if !members_dir.exists() {
            true // legacy personal vault: the founder manages
        } else {
            matches!(
                crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
                Some(crate::vault::members::MemberRole::Owner)
                    | Some(crate::vault::members::MemberRole::Admin)
            )
        };
        if !allowed {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "Only the owner or an admin can publish space policies.".into(),
            )));
        }
        crate::vault::policies::write_policies(&self.0.path, policies)
    }

    /// Read the published advisory policies. Any unlocked device may
    /// read (member surfaces render the hints); no keys involved.
    pub fn policies_list(&self) -> Result<Option<serde_json::Value>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::policies::read_policies(&self.0.path)
    }

    /// Access review (S4-4, ADR 0087 §3): one admin-facing JSON
    /// report answering "who can see what". Computed on demand from
    /// disk state; nothing persists. The S4-8 exposure summary rides
    /// here: a removed or reset member's grant ROWS survive the
    /// tombstone by design (only the expiry sweep prunes), so each
    /// surviving row names a collection the departing member could
    /// read while active — the credentials an admin should rotate
    /// (read bytes cannot be un-read; changing the passwords is the
    /// mitigation). Raw key material never enters the report.
    /// S4-5: the derived activity timeline — the space-wide feed
    /// synthesized from verified signed git history (newest-first).
    /// Reads leave no trace; nothing is persisted. Admin-gated like the
    /// access review: this is the audit surface.
    #[cfg(feature = "git-sync")]
    pub fn activity_timeline(&self, limit: usize) -> Result<serde_json::Value, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()?;
        let engine = crate::sync::engine::SyncEngine::new(&self.0.path, "timeline", None);
        let repo = engine.open_repo()?;
        let entries = crate::sync::engine::SyncEngine::derive_timeline(&repo, limit)?;
        Ok(serde_json::json!({ "timeline": entries }))
    }

    pub fn access_review(&self) -> Result<serde_json::Value, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()?;
        let sgk = self.0.unlocked().sgk()?;
        let now = crate::vault::collections::now_secs_pub();

        // Members: roles, trust, tombstones — the review's spine.
        let members = crate::vault::members::list_members(&self.0.path)?;
        let mut member_rows = Vec::new();
        for m in &members {
            member_rows.push(serde_json::json!({
                "id": m.id,
                "display_name": m.display_name,
                "email": m.email,
                "role": m.role,
                "trust": m.trust,
                "removed": m.removed,
                "reset": m.reset.as_ref().map(|r| serde_json::json!({
                    "successor": r.successor, "at": r.at,
                })),
            }));
        }

        // Collections: every grant with target + access + expiry,
        // decrypted names (admin device holds the SGK).
        let mut collection_rows = Vec::new();
        for (file, name) in crate::vault::collections::list_collections(&self.0.path, sgk)? {
            collection_rows.push(serde_json::json!({
                "id": file.id,
                "name": name,
                "grants": file.grants.iter().map(|g| serde_json::json!({
                    "kind": match g.target {
                        crate::vault::collections::GrantTarget::Member { .. } => "member",
                        crate::vault::collections::GrantTarget::Group { .. } => "group",
                    },
                    "id": match g.target {
                        crate::vault::collections::GrantTarget::Member { id } => id,
                        crate::vault::collections::GrantTarget::Group { id } => id,
                    },
                    "access": g.access,
                    "expires_at": g.expires_at,
                })).collect::<Vec<_>>(),
            }));
        }

        // Exposure (S4-8): tombstoned members × surviving grant rows.
        let exposed_ids: Vec<Uuid> = members
            .iter()
            .filter(|m| m.removed.is_some() || m.reset.is_some())
            .map(|m| m.id)
            .collect();
        let mut exposure = Vec::new();
        for tid in &exposed_ids {
            let mut hit_collections = Vec::new();
            for row in &collection_rows {
                for g in row["grants"].as_array().expect("grants array") {
                    if g["kind"] == "member"
                        && g["id"]
                            .as_str()
                            .map(|s| s == tid.to_string())
                            .unwrap_or(false)
                    {
                        hit_collections.push(serde_json::json!({
                            "id": row["id"],
                            "name": row["name"],
                            "access": g["access"],
                            "expires_at": g["expires_at"],
                        }));
                    }
                }
            }
            let m = members.iter().find(|m| m.id == *tid);
            exposure.push(serde_json::json!({
                "member_id": tid,
                "display_name": m.map(|m| m.display_name.clone()).unwrap_or_default(),
                "kind": if m.and_then(|m| m.removed).is_some() { "removed" } else { "reset" },
                "collections": hit_collections,
            }));
        }

        // Pre-flip boundary: members held the Root Key, so every flat
        // cipher was readable. Post-flip, flats are admin-surface only.
        let flipped = crate::vault::space_meta::shape_flipped(&self.0.path);

        // Groups (S4-2): membership lists are plaintext; the names ride
        // the GK, which the admin reaches through the SGK.
        let groups: Vec<_> = crate::vault::groups::list_groups(&self.0.path, sgk)?
            .into_iter()
            .map(|(f, name)| {
                serde_json::json!({
                    "id": f.id,
                    "name": name,
                    "member_count": f.members.len(),
                })
            })
            .collect();

        // Pending asks: quorum approvals, the join queue, and access
        // requests — everything waiting on an admin decision.
        let approvals: Vec<_> = self
            .pending_op_approvals()
            .iter()
            .map(|p| {
                serde_json::json!({
                    "kind": p.kind,
                    "params_digest": p.params_digest,
                    "initiated_by": p.initiated_by,
                    "required": p.required,
                    "approvals": p.approvals,
                    "params": p.params,
                })
            })
            .collect();
        let (join_rows, join_malformed) = crate::vault::members::list_requests(&self.0.path)?;
        let join_requests: Vec<_> = join_rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "req_id": r.req_id,
                    "display_name": r.display_name,
                    "secret_ok": r.secret_ok,
                })
            })
            .collect();
        let (access_rows, access_malformed) =
            // The JIT inbox resolves the acting device's member id and
            // refuses on legacy vaults (no member directory); the
            // founder sees an empty inbox instead of a failed report.
            if self.0.path.join(crate::vault::members::MEMBERS_DIR).exists() {
                self.access_requests_inbox()?
            } else {
                (Vec::new(), 0)
            };
        let access_requests: Vec<serde_json::Value> = access_rows
            .iter()
            .map(|r| {
                serde_json::json!({
                    "request_id": r.request_id,
                    "requester_name": r.requester_name,
                    "collection_id": r.collection_id,
                    "collection_name": r.collection_name,
                    "access": r.access,
                    "note": r.note,
                })
            })
            .collect();

        // Outbox mirrors (owner side): what is being mirrored to whom.
        // Contact display names resolve by signing pubkey; raw content
        // keys never leave this function.
        let outboxes = self.0.peers().outbox_list()?;
        let contacts = self.0.peers().contacts_list().unwrap_or_default();
        let contact_name = |pub_hex: &str| {
            contacts
                .iter()
                .find(|c| c.card.identity_signing_pubkey == pub_hex)
                .map(|c| c.card.display_name.clone())
        };
        let outbox_rows: Vec<_> = outboxes
            .iter()
            .map(|o| {
                serde_json::json!({
                    "outbox_id": o.outbox_id,
                    "path": o.path,
                    "recipient": contact_name(&o.recipient_signing_pub),
                    "recipient_signing_pub": o.recipient_signing_pub,
                    "published": o.published.len(),
                })
            })
            .collect();

        Ok(serde_json::json!({
            "generated_at": now,
            "flipped": flipped,
            "members": member_rows,
            "collections": collection_rows,
            "groups": groups,
            "exposure": exposure,
            "pending": {
                "approvals": approvals,
                "join_requests": join_requests,
                "join_malformed": join_malformed,
                "access_requests": access_requests,
                "access_malformed": access_malformed,
            },
            "outboxes": outbox_rows,
        }))
    }

    /// Delegated manage (S3-5): Owner/Admin pass structurally; a legacy
    /// vault (no member directory) is admin-equivalent; otherwise the
    /// device's member must hold a LIVE `manage` grant on this exact
    /// collection. Mirrors the sync-layer authority (the policy admits
    /// `meta/collections/<id>/**` writes from the parent tree's manage
    /// grants), so a commit this gate allows is verifiable on every
    /// peer and can never wedge the vault's sync.
    pub(crate) fn assert_can_manage_collection(&self, id: Uuid) -> Result<(), BaluardError> {
        if !self
            .0
            .path
            .join(crate::vault::members::MEMBERS_DIR)
            .exists()
        {
            return Ok(());
        }
        match crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id) {
            Some(crate::vault::members::MemberRole::Owner)
            | Some(crate::vault::members::MemberRole::Admin) => Ok(()),
            // S3-5 review F3: a demoted Viewer can carry a stale manage
            // grant (role changes never strip grants). The sync layer's
            // Editor floor would refuse their commits on every peer and
            // wedge the vault, so the local gate refuses up front,
            // grant or no grant.
            Some(crate::vault::members::MemberRole::Viewer) => Err(VaultError::InvalidOperation(
                "You do not have permission to manage that collection.".into(),
            )
            .into()),
            Some(_) => {
                let member_id =
                    crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id);
                let collections = crate::vault::collections::list_collections(
                    &self.0.path,
                    self.0.unlocked().sgk()?,
                )
                .unwrap_or_default();
                let manages = member_id.is_some_and(|m| {
                    collections.into_iter().any(|(f, _)| {
                        f.id == id
                            && crate::vault::groups::effective_access(
                                &f.grants,
                                m,
                                &|gid| {
                                    crate::vault::collections::load_group_memberships(&self.0.path)
                                        .into_iter()
                                        .find(|(id2, _)| *id2 == gid)
                                        .map(|(_, ms)| ms)
                                },
                                crate::vault::collections::now_secs_pub(),
                            ) == Some(crate::vault::collections::CollectionAccess::Manage)
                    })
                });
                if manages {
                    Ok(())
                } else {
                    Err(VaultError::InvalidOperation(
                        "You do not have permission to manage that collection.".into(),
                    )
                    .into())
                }
            }
            None => Err(VaultError::InvalidOperation(
                "You do not have permission to manage that collection.".into(),
            )
            .into()),
        }
    }

    // ── Collections (S3-1) ──────────────────────────────────────────────

    /// List collections with decrypted names (any unlocked member).
    pub fn collections_list(
        &self,
    ) -> Result<
        Vec<(
            Uuid,
            String,
            Vec<crate::vault::collections::CollectionGrant>,
        )>,
        BaluardError,
    > {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Ok(
            crate::vault::collections::list_collections(&self.0.path, self.0.unlocked().sgk()?)?
                .into_iter()
                .map(|(f, name)| (f.id, name, f.grants))
                .collect(),
        )
    }

    /// S3-7c / 4.8: the member-side listing — collections this device's
    /// member can open, names decrypted through the per-member grant
    /// wrap. No group key involved.
    pub fn my_collections_list(
        &self,
    ) -> Result<Vec<crate::vault::collections::MemberCollectionRow>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let unlocked = self.0.unlocked();
        let identity = unlocked.identity.as_ref().ok_or_else(|| {
            BaluardError::from(VaultError::InvalidOperation(
                "This device has no member identity.".into(),
            ))
        })?;
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                BaluardError::from(VaultError::InvalidOperation(
                    "This device is not a member of this space yet.".into(),
                ))
            })?;
        Ok(
            crate::vault::collections::list_member_collections_with_hybrid(
                &self.0.path,
                &member_id,
                identity.wrapping_secret(),
                Some(&identity.hybrid_wrapping_secret_bytes()[..]),
            ),
        )
    }

    /// Admin-gated throughout: group management is the admin surface
    /// (who may do what defaults to admins per the power-pack doctrine).
    fn assert_group_admin(&self) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()
    }

    /// List groups with decrypted names (any unlocked member — the
    /// membership lists are plaintext and the names ride the GK, which
    /// members reach through their gkwrap only for groups they are in;
    /// this listing is the ADMIN view, so it needs the SGK).
    pub fn groups_list(&self) -> Result<Vec<(Uuid, String, Vec<Uuid>)>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Ok(
            crate::vault::groups::list_groups(&self.0.path, self.0.unlocked().sgk()?)?
                .into_iter()
                .map(|(f, name)| (f.id, name, f.members))
                .collect(),
        )
    }

    /// Expiry-that-rotates (plan line 153): drop grants whose
    /// `expires_at` has passed and rotate the affected collections'
    /// keys. Admin-gated — meta/collections/** is Admin-only at the git
    /// layer, so a non-admin sweep would mint a refused commit and wedge
    /// every peer's pull.
    /// Converge a crash-interrupted sweep before any op that rewrites the
    /// same pending marker. Rotations recorded on the marker are carried
    /// only when the live def actually holds the new CK (a rotation whose
    /// def never flipped is dropped — its files are still old-keyed and a
    /// fresh sweep rotates again). The marker clears only after every
    /// carry succeeded; an unreadable def keeps the marker, because
    /// overwriting it with the next rotation would destroy the old CK
    /// the uncarried entries still need.
    pub(crate) fn converge_pending_sweeps(
        &self,
        sgk: &crate::keys::hierarchy::SpaceGroupKey,
    ) -> Result<(), BaluardError> {
        let pending_rotations = crate::vault::collections::read_sweep_pending(&self.0.path);
        if pending_rotations.is_empty() {
            return Ok(());
        }
        let mut carried_all = true;
        let mut stuck: Vec<Uuid> = Vec::new();
        for rot in &pending_rotations {
            if !crate::vault::collections::collections_file_path(&self.0.path, &rot.collection_id)
                .exists()
            {
                // Definitively gone: the collection was deleted after the
                // marker was written, so nothing holds the new CK and the
                // row is stale. Keeping it would wedge every rotation
                // forever on a def that can never come back.
                continue;
            }
            let flipped = match crate::vault::collections::open_collection(
                &self.0.path,
                sgk,
                &rot.collection_id,
            ) {
                Ok((def, _)) => {
                    match crate::vault::collections::unwrap_ck(&def, sgk) {
                        Ok(ck) => ck.as_ref() == rot.new_ck.as_ref(),
                        // The def exists but will not open (damage, wrong
                        // epoch): indeterminate, keep the marker rather
                        // than clear it on a guess.
                        Err(_) => {
                            carried_all = false;
                            stuck.push(rot.collection_id);
                            continue;
                        }
                    }
                }
                // A def that cannot be read is indeterminate, not
                // unflipped: clearing the marker on a guess can
                // strand entries under a destroyed key.
                Err(_) => {
                    carried_all = false;
                    stuck.push(rot.collection_id);
                    continue;
                }
            };
            if flipped && self.reencrypt_after_sweep(rot).is_err() {
                carried_all = false;
                stuck.push(rot.collection_id);
            }
        }
        if carried_all {
            crate::vault::collections::clear_sweep_pending(&self.0.path);
            Ok(())
        } else {
            let names = stuck
                .iter()
                .map(|id| id.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(VaultError::Metadata(format!(
                "an earlier collection sweep did not finish (collections {names}); it must converge before another rotation"
            ))
            .into())
        }
    }

    /// Re-encrypt every entry and trash item under one swept collection's
    /// directory from the outgoing CK's item key to the new CK's, at the
    /// envelope's own epoch and seq (content unchanged). Per-file
    /// best-effort: one corrupt entry must not wedge the sweep — it is
    /// named loudly and left behind instead.
    pub(crate) fn reencrypt_after_sweep(
        &self,
        rot: &crate::vault::collections::SweptRotation,
    ) -> Result<(), BaluardError> {
        let Some(dir) = &rot.dir else {
            return Ok(());
        };
        let mut carried_all = true;
        for sub in ["ciphers", "trash"] {
            let dir_path = self.0.path.join(sub).join(dir);
            let Ok(entries) = std::fs::read_dir(&dir_path) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("enc") {
                    continue;
                }
                let result = self.reencrypt_one_after_sweep(rot, &path);
                if let Err(e) = result {
                    eprintln!(
                        "sweep: could not carry {} into the collection's new key ({e}); the entry is left behind",
                        path.display()
                    );
                    carried_all = false;
                }
            }
        }
        if carried_all {
            Ok(())
        } else {
            // Keep the pending marker so converge_pending_sweeps retries;
            // clearing it here would strand every uncarried entry under
            // the destroyed old collection key.
            Err(VaultError::Metadata(
                "sweep carry incomplete; the pending marker stays for retry".into(),
            )
            .into())
        }
    }

    fn reencrypt_one_after_sweep(
        &self,
        rot: &crate::vault::collections::SweptRotation,
        path: &std::path::Path,
    ) -> Result<(), BaluardError> {
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| VaultError::Corrupt("entry path has no name".into()))?;
        let cipher_id: Uuid = stem
            .parse()
            .map_err(|e| VaultError::Corrupt(format!("entry name is not an id: {e}")))?;
        let envelope_bytes = std::fs::read(path)?;
        let envelope = crate::vault::envelope::deserialize(&envelope_bytes)?;
        let key_epoch = envelope.header.key_epoch;
        let new_item_probe = crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
            &rot.new_ck,
            cipher_id,
            key_epoch,
        );
        // Idempotency: converge retries a kept marker, and an already
        // carried entry only opens under the NEW key. Re-carrying it
        // would fail the old-key decrypt below and wedge the marker
        // forever.
        if crate::vault::cipher::decrypt_cipher_raw(
            self.0.vault_id,
            cipher_id,
            &crate::vault::cipher::CipherFile {
                id: cipher_id,
                envelope_bytes: envelope_bytes.clone(),
            },
            &new_item_probe,
        )
        .is_ok()
        {
            return Ok(());
        }
        let old_item = crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
            &rot.old_ck,
            cipher_id,
            key_epoch,
        );
        let file = crate::vault::cipher::CipherFile {
            id: cipher_id,
            envelope_bytes,
        };
        let schema_guard =
            cipher::ensure_schema_writable_raw(self.0.vault_id, cipher_id, &file, &old_item);
        if matches!(
            schema_guard,
            Err(BaluardError::Vault(VaultError::ItemSchemaTooNew(_)))
        ) {
            // Newer-schema entry: move the bytes to the new CK untouched,
            // the same escape hatch rotation uses. Skipping it would
            // destroy it — the CK is already rotated and item keys derive
            // from it.
            let new_item = crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
                &rot.new_ck,
                cipher_id,
                key_epoch,
            );
            let mut staged: Vec<(PathBuf, PathBuf)> = Vec::new();
            self.0.ciphers().rewrap_unknown_kind_cipher(
                path,
                &file,
                &old_item,
                &new_item,
                key_epoch,
                &mut staged,
            )?;
            for (tmp, dest) in staged {
                std::fs::rename(&tmp, &dest)?;
            }
            return Ok(());
        }
        schema_guard?;
        let mut existing =
            crate::vault::cipher::decrypt_cipher(self.0.vault_id, cipher_id, &file, &old_item)?;
        let mut input = CipherInput {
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
        let new_item = crate::keys::hierarchy::SpaceGroupKey::derive_item_key_from_ck(
            &rot.new_ck,
            cipher_id,
            key_epoch,
        );
        // Attachment blobs are encrypted with the cipher's item key, so
        // they ride the same CK rotation (the mirror of the rotation
        // twins' attachment block — without this every blob is stranded).
        for (attach_idx, attach_meta) in existing.attachments.iter().enumerate() {
            let attach_path = self
                .0
                .path
                .join("entries")
                .join(cipher_id.to_string())
                .join("attachments")
                .join(format!("{}.enc", attach_meta.id));
            if !attach_path.exists() {
                continue;
            }
            let attach_uuid: Uuid = attach_meta
                .id
                .parse()
                .map_err(|e| VaultError::Corrupt(format!("attachment id not a uuid: {e}")))?;
            let enc_blob = std::fs::read(&attach_path)?;
            // Same idempotency probe as the entry: a crash between
            // attachment carries leaves some blobs on the new key, and
            // re-carrying one must skip instead of failing the retry
            // forever (the old-key decrypt below can never open it).
            if let Ok(mut probe) = crate::vault::attachment::decrypt_attachment(
                self.0.vault_id,
                cipher_id,
                attach_uuid,
                new_item.as_bytes(),
                &enc_blob,
            ) {
                // Blob already re-carried by a crashed prior pass: its
                // bytes are current, so the pin tracks them too (B3).
                input.attachments[attach_idx].blob_sha256 =
                    crate::vault::attachment::blob_sha256(&enc_blob);
                probe.zeroize();
                continue;
            }
            let mut plaintext = crate::vault::attachment::decrypt_attachment(
                self.0.vault_id,
                cipher_id,
                attach_uuid,
                old_item.as_bytes(),
                &enc_blob,
            )?;
            let env_version = self.0.write_envelope_version();
            let new_enc = crate::vault::attachment::encrypt_attachment_with_version(
                env_version,
                self.0.vault_id,
                cipher_id,
                attach_uuid,
                new_item.as_bytes(),
                &plaintext,
                key_epoch,
                existing.update_seq,
            )?;
            plaintext.zeroize();
            input.attachments[attach_idx].blob_sha256 =
                crate::vault::attachment::blob_sha256(&new_enc);
            let attach_tmp = attach_path.with_extension("enc.tmp");
            std::fs::write(&attach_tmp, &new_enc)?;
            std::fs::rename(&attach_tmp, &attach_path)?;
        }
        let env_version = self.0.write_envelope_version();
        let new_file = crate::vault::cipher::encrypt_cipher_with_version(
            env_version,
            self.0.vault_id,
            cipher_id,
            &input,
            &new_item,
            key_epoch,
            existing.update_seq,
        )?;
        super::key_lifecycle::zeroize_decrypted_cipher(&mut existing);
        let tmp_path = path.with_extension("enc.tmp");
        std::fs::write(&tmp_path, &new_file.envelope_bytes)?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    }

    // ── S3-7a: Space Meta Key groundwork ──

    /// Readiness counts for the Team-shape flip. Admin-gated.
    pub fn space_status(&self) -> Result<crate::vault::space_meta::SpaceStatus, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()?;
        let mut st = crate::vault::space_meta::status(&self.0.path, self.0.unlocked().root()?)?;
        // S3-7b completion: the rotation reminder is PERSISTENT — a flip
        // without a following rotation leaves pre-flip members' historical
        // keywraps able to unwrap the current root, so status says so
        // until an epoch bump proves the rotation ran.
        st.needs_rotation = st.flipped_epoch == Some(self.0.unlocked().current_epoch);
        Ok(st)
    }

    /// S3-7b: whether this device belongs to an Owner/Admin member (or
    /// to no member row — legacy/founding devices are admin-equivalent).
    pub(crate) fn device_maps_to_admin(&self, dev_id: Uuid) -> bool {
        // Legacy founder: no member directory at all — the founding device
        // is the admin by construction. With a directory present, ANY
        // unresolvable device (no binding, tombstoned row, ambiguous
        // bindings) is NOT admin-mapped: the unwrap_or(true) fallback here
        // let a reset admin's tombstoned resolution ride the admin unlock
        // path again (the 2026-10-01 fix round; same class as the
        // bc38e16 tombstone fix).
        if !self
            .0
            .path
            .join(crate::vault::members::MEMBERS_DIR)
            .exists()
        {
            return true;
        }
        crate::vault::members::member_id_for_device(&self.0.path, dev_id)
            .and_then(|m| {
                crate::vault::members::list_members(&self.0.path)
                    .ok()
                    .and_then(|rows| {
                        rows.iter().find(|r| r.id == m).map(|r| {
                            // Tombstones kill the mapping: a reset or
                            // removed row keeps its role field, but the
                            // device behind it must not read as an
                            // admin anywhere — unlock dispatch, rotation
                            // staging, rekey adoption, and keywrap
                            // stripping all share this predicate.
                            matches!(
                                r.role,
                                crate::vault::members::MemberRole::Owner
                                    | crate::vault::members::MemberRole::Admin
                            ) && r.reset.is_none()
                                && r.removed.is_none()
                        })
                    })
            })
            .unwrap_or(false)
    }

    /// Delete the device keywraps of non-admin members' devices (S3-7b:
    /// their unlock path no longer needs — and must no longer hold — the
    /// Root Key). Devices that cannot be resolved to a member (legacy
    /// solo vaults, founding devices) are left untouched.
    pub(crate) fn strip_member_keywraps(&self) -> usize {
        let keywrap_dir = self.0.path.join("meta/keywrap");
        let Ok(entries) = std::fs::read_dir(&keywrap_dir) else {
            return 0;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let Some(id_str) = name.strip_suffix(".json") else {
                continue;
            };
            let Ok(dev_id) = Uuid::parse_str(id_str) else {
                continue;
            };
            if dev_id == self.0.device_id {
                continue; // never strip the acting device's own wrap
            }
            if !self.device_maps_to_admin(dev_id) {
                // Best-effort; a leftover file is stripped on the next flip
                // call. Non-admin members' unlock tail never opens it; an
                // elevated member's admin unlock path needs it, and
                // device_maps_to_admin keeps their wraps right here.
                if std::fs::remove_file(entry.path()).is_ok() {
                    removed += 1;
                }
            }
        }
        removed
    }

    // ── S3-6: request-access JIT ──

    /// The caller's own pending asks.
    pub fn my_access_requests(
        &self,
    ) -> Result<Vec<crate::vault::access_requests::OwnRequestRow>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let member_id = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("This device is not a member of this vault.".into())
            })?;
        crate::vault::access_requests::list_own_requests(&self.0.path, member_id)
    }

    /// The approver inbox (admin surface): decrypted pending asks plus a
    /// count of inert files (malformed, tampered, or not addressed to this
    /// approver).
    pub fn access_requests_inbox(
        &self,
    ) -> Result<(Vec<crate::vault::access_requests::AccessRequestRow>, usize), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let approver = crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("This device is not a member of this vault.".into())
            })?;
        crate::vault::access_requests::list_inbox_with_hybrid(
            &self.0.path,
            approver,
            identity.wrapping_secret(),
            Some(&identity.hybrid_wrapping_secret_bytes()[..]),
            self.0.unlocked().sgk()?,
        )
    }

    /// The catalog as requesters see it (any unlocked member; empty when
    /// the org has not published one).
    pub fn catalog_entries(
        &self,
    ) -> Result<Vec<crate::vault::access_requests::CatalogEntry>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Ok(crate::vault::access_requests::catalog_list(&self.0.path))
    }

    /// S1a-6: member removal + offboarding (§4.2, scenario J; the
    /// boundary S1a-5 documented). Admin-only batch: tombstones each
    /// member row (terminal, entries preserved), strikes their devices
    /// from the registry, deletes their keywraps and activity entries,
    /// then rotates the Root Key once — survivors are re-keyed via the
    /// P3 keywrap staging, the removed devices' wrapped copies die.
    /// Pre-flight refusals: locked vault, non-admin actor, owner rows,
    /// the actor's own member, unknown or already-tombstoned rows.
    /// Provider seat removal is confirmed separately (S1b collaborator
    /// ops) — this call is repo-side only.
    /// P8c-2: the removal pre-flight — authorization, batch validation,
    /// and the transport seats to strike. Single source of truth: called
    /// by member_remove (authoritative) and by the daemon route BEFORE
    /// its provider strikes, so seat operations can never run for an
    /// unauthorized caller or an invalid batch.
    pub fn member_remove_precheck(
        &self,
        member_ids: &[uuid::Uuid],
    ) -> Result<Vec<String>, BaluardError> {
        self.member_remove_precheck_inner(member_ids, true)
    }

    fn member_remove_precheck_inner(
        &self,
        member_ids: &[uuid::Uuid],
        check_quorum: bool,
    ) -> Result<Vec<String>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        if member_ids.is_empty() {
            return Err(VaultError::InvalidOperation(
                "member_remove needs at least one member".into(),
            )
            .into());
        }
        // Quorum first: a refusal must land BEFORE any seat strike.
        // check_quorum is false ONLY for member_remove's internal
        // re-validation — the approval was already consumed by the
        // caller's precheck, and re-entering the gate here would raise
        // a fresh ask after the seats were struck.
        if check_quorum {
            // Digest over the SORTED ids: two admins listing the same
            // batch in different orders must approve the same ask.
            let mut sorted = member_ids.to_vec();
            sorted.sort();
            let params = serde_json::json!({ "member_ids": sorted });
            self.quorum_gate("member_remove", &params)?;
            // Mark the chain: member_remove's internal re-validation
            // must not re-enter the gate (the approval is consumed).
            *self.0.quorum_satisfied.lock().expect("quorum flag") = Some((
                "member_remove".to_string(),
                crate::vault::approvals::op_digest("member_remove", &params),
            ));
        }
        self.assert_can_manage_members()?;
        let actor_member =
            crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id);

        // S1a-6 review: the offboarding rotation's own preconditions are
        // checked HERE, before any row/seam mutation — otherwise a
        // rotation failure would strand tombstoned rows + deleted
        // keywraps with the Root Key unrotated, and a retry would be
        // refused as "already tombstoned".
        if !self.0.device_manager.writes_allowed() {
            return Err(VaultError::Corrupt(
                "rotation in progress, use finalize_rotation()".into(),
            )
            .into());
        }
        {
            let seal_key = self.0.devkey_seal();
            load_device_privkeys(&self.0.path, self.0.device_id, seal_key.as_deref())?;
        }
        let mut seen = std::collections::BTreeSet::new();
        // P8c: transport seats to strike at the provider BEFORE the
        // rotation push (collected during pre-flight row reads).
        let mut transport_usernames: Vec<String> = Vec::new();
        for id in member_ids {
            if !seen.insert(*id) {
                return Err(VaultError::InvalidOperation(
                    "duplicate member in removal batch".into(),
                )
                .into());
            }
            if actor_member == Some(*id) {
                return Err(VaultError::InvalidOperation(
                    "removing your own member row would lock you out".into(),
                )
                .into());
            }
            let Some(row) = crate::vault::members::member_file_by_id(&self.0.path, *id) else {
                return Err(VaultError::InvalidOperation(format!("member {id} not found")).into());
            };
            if row.role == crate::vault::members::MemberRole::Owner {
                return Err(VaultError::InvalidOperation(
                    "the owner row cannot be removed (transfer ownership first)".into(),
                )
                .into());
            }
            if row.reset.is_some() || row.removed.is_some() {
                return Err(VaultError::InvalidOperation(format!(
                    "member {id} is already tombstoned"
                ))
                .into());
            }
            // P8c: remember the transport seat so the caller can strike it
            // at the provider BEFORE pushing the rotation.
            if let Some(username) = row
                .transport_username
                .as_deref()
                .filter(|u| !u.trim().is_empty())
            {
                transport_usernames.push(username.to_string());
            }
        }
        Ok(transport_usernames)
    }

    /// §13: an admin claims ownership when the Owner cannot act
    /// (incapacitated, gone, or lost device AND recovery phrase). The
    /// voluntary transfer gate stays untouched; this op is its own
    /// gated entry so peers approving the ask see exactly what they
    /// approve. The quorum gate binds BOTH member ids, so an ask
    /// recorded against one owner can never execute against another.
    /// `new_owner_id` is explicit (the house re-call-to-confirm
    /// pattern): the co-approver repeats the SAME ask, so the params
    /// must not depend on who calls.
    /// Date-only ISO 8601 UTC stamp for notice copy (Hinnant
    /// civil_from_days; no chrono dependency in core).
    fn iso_date_utc(secs: u64) -> String {
        let days_since_epoch = (secs / 86400) as i64;
        let z = days_since_epoch + 719468;
        let era = if z >= 0 {
            z / 146097
        } else {
            (z - 146096) / 146097
        };
        let doe = (z - era * 146097) as u32;
        let yoe = (doe - doe / 4 + doe / 100 - doe / 400) / 365;
        let y = (yoe as i64) + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        format!("{y:04}-{m:02}-{d:02}")
    }

    /// Re-verify a contest record's embedded approvals against the
    /// live roster, live threshold, and this exact ask. The record file
    /// rides an Admin-writable directory, so only the signatures make
    /// it proof; ids and timestamps are decoration.
    fn verify_contest_approvals(
        &self,
        record: &crate::vault::members::OwnershipContest,
        ask: &serde_json::Value,
    ) -> Result<(), BaluardError> {
        let required = self.0.get_settings()?.quorum_admin_ops.unwrap_or(1).max(1);
        let deny = |why: &str| {
            BaluardError::from(VaultError::InvalidOperation(format!(
                "the contest record does not prove this claim ({why}); re-run the claim to re-confirm it"
            )))
        };
        // The digest is computed over the gate params — the ask plus the
        // prestate fingerprint — exactly as the arm-time gate did.
        let mut gate_ask = ask.clone();
        if let Some(pre) = self.approval_prestate("ownership_claim", ask) {
            gate_ask["__prestate"] = pre;
        }
        let digest = crate::vault::approvals::op_digest("ownership_claim", &gate_ask);
        if record.params_digest != digest {
            return Err(deny("the ask has changed since the record was written"));
        }
        // The window derives from the gate's signed ask time: a restored
        // record with a tampered window_until never executes.
        let ask_time = if record.ask_initiated_at != 0 {
            record.ask_initiated_at
        } else {
            record.confirmed_at
        };
        if record.window_until
            != ask_time.saturating_add(crate::vault::members::OWNERSHIP_CONTEST_WINDOW_SECS)
        {
            return Err(deny("the recorded window does not match the confirmed ask"));
        }
        // Below the two-admin knob the gate collected no signatures at
        // arm time; the digest match above still proves a real gate run
        // wrote the record, and the window plus the owner's cancel are
        // the documented control there (quorum 2 is the cryptographic
        // one).
        if required <= 1 {
            return Ok(());
        }
        let msg = crate::vault::approvals::approval_message(
            "ownership_claim",
            &record.params_digest,
            self.0.vault_id,
            record.ask_initiated_at,
            &record.nonce,
        );
        let mut distinct = std::collections::HashSet::new();
        for entry in &record.approvals {
            let Some(row) = crate::vault::members::member_file_by_id(&self.0.path, entry.member)
            else {
                continue;
            };
            if !matches!(
                row.role,
                crate::vault::members::MemberRole::Owner | crate::vault::members::MemberRole::Admin
            ) || row.reset.is_some()
                || row.removed.is_some()
            {
                continue;
            }
            let Some(pub_hex) = row.identity_signing_pubkey.as_deref() else {
                continue;
            };
            let (Ok(pk_bytes), Ok(sig_bytes)) = (hex::decode(pub_hex), hex::decode(&entry.sig))
            else {
                continue;
            };
            let (Ok(pk_arr), Ok(sig_arr)) = (
                <[u8; 32]>::try_from(pk_bytes.as_slice()),
                <[u8; 64]>::try_from(sig_bytes.as_slice()),
            ) else {
                continue;
            };
            let Ok(pk) = crate::crypto::signature::verifying_key_from_bytes(&pk_arr) else {
                continue;
            };
            let sig = ed25519_dalek::Signature::from_bytes(&sig_arr);
            if crate::crypto::signature::verify(&pk, &msg, &sig).is_ok() {
                distinct.insert(entry.member);
            }
        }
        if distinct.len() < required as usize {
            return Err(deny("too few live admin signatures verify"));
        }
        Ok(())
    }

    /// D61 contest window, visibility: the pending claim (if any) for
    /// owner-device notice surfaces. Returns (old_owner, new_owner,
    /// window_until unix seconds).
    pub fn ownership_contest_status(
        &self,
    ) -> Result<Option<(uuid::Uuid, uuid::Uuid, u64)>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()?;
        Ok(crate::vault::members::load_ownership_contest(&self.0.path)
            .map(|p| (p.old_owner_id, p.new_owner_id, p.window_until)))
    }

    /// S1a-8: list queued join requests. Returns the well-shaped
    /// requests (secret state included) plus a count of malformed files
    /// (skipped, inert until denied). Admin-gated.
    pub fn join_queue_list(
        &self,
    ) -> Result<(Vec<crate::vault::members::JoinRequest>, usize), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.assert_can_manage_members()?;
        crate::vault::members::list_requests(&self.0.path)
    }

    pub(crate) fn emit_share_event(
        &self,
        kind: crate::vault::events::ShareEventKind,
        detail: impl Into<String>,
    ) {
        let unlocked = match &self.0.state {
            VaultState::Unlocked(u) => u,
            VaultState::Locked => return,
        };
        let _ = crate::vault::events::append(
            &self.0.path,
            self.0.vault_id,
            &unlocked.meta_ikm(),
            unlocked.current_epoch,
            kind,
            detail,
        );
    }

    /// S1b-1: the Activity surface — up to `limit` most recent sharing
    /// events in CHRONOLOGICAL order (oldest first at index 0). Errors
    /// propagate (corrupt log = tamper, fail closed).
    pub fn share_events(
        &self,
        limit: usize,
    ) -> Result<Vec<crate::vault::events::ShareEvent>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let unlocked = self.0.unlocked();
        let mut events =
            crate::vault::events::load(&self.0.path, self.0.vault_id, &unlocked.meta_ikm())?;
        if events.len() > limit {
            let drop = events.len() - limit;
            events.drain(..drop);
        }
        Ok(events)
    }

    /// S1b-1: this device's local refusal log — human lines recording
    /// commits THIS client refused during verification (policy or
    /// roster layer). Local-only by design: each client records what it
    /// saw. Chronological order (oldest first), capped like the log
    /// itself.
    pub fn refusal_log(&self, limit: usize) -> Vec<String> {
        let path = self.0.path.join("meta/refusals.log");
        let Ok(data) = std::fs::read_to_string(&path) else {
            return Vec::new();
        };
        let mut lines: Vec<String> = data.lines().map(|l| l.to_string()).collect();
        if lines.len() > limit {
            let drop = lines.len() - limit;
            lines.drain(..drop);
        }
        lines
    }

    pub(crate) fn assert_collection_write(&self, collection_id: &Uuid) -> Result<(), BaluardError> {
        let is_admin = matches!(
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
            Some(crate::vault::members::MemberRole::Owner)
                | Some(crate::vault::members::MemberRole::Admin)
        );
        if is_admin || !self.0.path.join("meta/members").is_dir() {
            return Ok(());
        }
        // S3-5 review (restored, S3-7c F3): a demoted Viewer keeps a stale
        // write grant — peers apply the Editor floor, so a Viewer-authored
        // write would wedge sync. Refuse here, before any commit exists.
        if matches!(
            crate::vault::members::member_role_for_device(&self.0.path, self.0.device_id),
            Some(crate::vault::members::MemberRole::Viewer)
        ) {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "You do not have write access to that collection.".into(),
            )));
        }
        let Some(member_id) =
            crate::vault::members::member_id_for_device(&self.0.path, self.0.device_id)
        else {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "You do not have write access to that collection.".into(),
            )));
        };
        // S3-7c: read the collection file's plaintext grant rows directly
        // — no SGK needed, so member devices can run this gate.
        let file_path =
            crate::vault::collections::collections_file_path(&self.0.path, collection_id);
        let bytes = std::fs::read(&file_path).map_err(|_| {
            BaluardError::from(VaultError::InvalidOperation(
                "That collection no longer exists.".into(),
            ))
        })?;
        let file: crate::vault::collections::CollectionFile = serde_json::from_slice(&bytes)
            .map_err(|_| {
                BaluardError::from(VaultError::InvalidOperation(
                    "That collection's record is damaged.".into(),
                ))
            })?;
        let has_grant = file.id == *collection_id
            && crate::vault::groups::effective_access(
                &file.grants,
                member_id,
                &|gid| {
                    crate::vault::collections::load_group_memberships(&self.0.path)
                        .into_iter()
                        .find(|(id2, _)| *id2 == gid)
                        .map(|(_, ms)| ms)
                },
                crate::vault::collections::now_secs_pub(),
            )
            .is_some_and(|a| {
                matches!(
                    a,
                    crate::vault::collections::CollectionAccess::Write
                        | crate::vault::collections::CollectionAccess::Manage
                )
            });
        if !has_grant {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "You do not have write access to that collection.".into(),
            )));
        }
        Ok(())
    }
}
