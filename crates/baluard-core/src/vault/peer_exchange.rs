//! Peer exchange domain facade: contacts, outboxes, packages, reveals,
//! templates, and invites.

use super::ciphers::CipherRead;
use base64::Engine as _;
use uuid::Uuid;

use super::handle::VaultHandle;
use crate::error::{BaluardError, VaultError};

#[derive(Clone, Copy)]
pub struct PeerExchangeView<'a>(pub(crate) &'a VaultHandle);

pub struct PeerExchangeMut<'a>(pub(crate) &'a mut VaultHandle);

impl<'a> PeerExchangeMut<'a> {
    pub fn as_view(&self) -> PeerExchangeView<'_> {
        PeerExchangeView(self.0)
    }

    /// S1a-3: import a standalone contact card code (out-of-band card
    /// exchange, not tied to a join). Signature is verified against the
    /// card's own identity key; the entry lands at Channel until the
    /// code check.
    pub fn contacts_import_card(
        &mut self,
        card_code: &str,
    ) -> Result<crate::vault::contacts::ContactTrust, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let code_bytes = base64::engine::general_purpose::URL_SAFE
            .decode(card_code)
            .map_err(|e| VaultError::Metadata(format!("bad card code: {e}")))?;
        let card: crate::vault::contacts::SignedContactCard =
            serde_json::from_slice(&code_bytes)
                .map_err(|e| VaultError::Metadata(format!("bad card code: {e}")))?;
        card.verify()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        crate::vault::contacts::upsert_contact(
            &self.0.path,
            &*self.as_view().contacts_key()?,
            &card.card,
            crate::vault::contacts::ContactTrust::Channel,
            now,
        )
    }

    /// S1a-3: import a joiner's contact card from their introduction
    /// code. Signature is verified against the card's own identity key;
    /// the entry lands at Channel (Level 1) until the code check.
    pub fn contacts_import_intro(
        &mut self,
        intro_code: &str,
    ) -> Result<crate::vault::contacts::ContactTrust, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let intro = crate::vault::members::Introduction::decode(intro_code)?;
        let Some(card) = intro.contact_card else {
            return Err(VaultError::InvalidOperation(
                "introduction carries no contact card".into(),
            )
            .into());
        };
        card.verify()?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        crate::vault::contacts::upsert_contact(
            &self.0.path,
            &*self.as_view().contacts_key()?,
            &card.card,
            crate::vault::contacts::ContactTrust::Channel,
            now,
        )
    }

    /// S1a-3: record the Level 2 code check — both sides displayed the
    /// verification code and confirmed the match. Upgrades the contact
    /// to Verified.
    pub fn contacts_mark_verified(
        &mut self,
        identity_signing_pubkey: &str,
    ) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::contacts::mark_verified(
            &self.0.path,
            &*self.as_view().contacts_key()?,
            identity_signing_pubkey,
        )
    }

    /// Remove a contact from the address book. The dial position is
    /// local state; removing a contact never revokes anything the
    /// contact already received.
    pub fn contacts_remove(&mut self, identity_signing_pubkey: &str) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::contacts::remove_contact(
            &self.0.path,
            &*self.as_view().contacts_key()?,
            identity_signing_pubkey,
        )
    }

    /// S2 IS-3: open an item package and import the item as a fresh
    /// entry (new id, this vault's keys). Returns (new cipher id, sender
    /// display name from the verified card).
    pub fn import_item_package(
        &mut self,
        package_bytes: &[u8],
    ) -> Result<(Uuid, String), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let payload = crate::vault::packages::open_package(package_bytes, identity)?;
        let mut item = payload.item;
        // Defense in depth: the exporter strips these, a hostile
        // hand-built payload does not get to resurrect them. Passkeys
        // included: a planted credential would import a fake live
        // login the recipient might trust.
        item.attachments.clear();
        item.password_history.clear();
        item.folder_id = None;
        item.archived = false;
        item.created_at = None;
        PeerExchangeView::strip_fido2(&mut item);
        let cipher_id = self.0.ciphers_mut().add_cipher(&item)?;
        Ok((cipher_id, payload.sender_card.card.display_name.clone()))
    }

    /// Mint a role template (admin-gated). Names and grant structure
    /// are sealed inside meta/templates.enc, never on disk in the clear.
    pub fn template_create(
        &mut self,
        name: &str,
        role: crate::vault::members::MemberRole,
        grants: Vec<crate::vault::templates::TemplateGrant>,
    ) -> Result<crate::vault::templates::RoleTemplate, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.0.spaces().assert_can_manage_members()?;
        crate::vault::templates::validate_template(name, role, &grants)?;
        let root_key = self.0.unlocked().root()?.as_bytes();
        let mut all = crate::vault::templates::load_templates(&self.0.path, root_key)?;
        if all.len() >= crate::vault::templates::MAX_TEMPLATES {
            return Err(VaultError::InvalidOperation(
                "That vault has too many templates. Delete one first.".into(),
            )
            .into());
        }
        let template = crate::vault::templates::RoleTemplate {
            id: uuid::Uuid::new_v4(),
            name: name.trim().to_string(),
            role,
            grants,
            created_at: crate::vault::templates::now_secs(),
        };
        all.push(template.clone());
        crate::vault::templates::save_templates(&self.0.path, root_key, &all)?;
        Ok(template)
    }

    /// Delete a role template (admin-gated). Pending invites keep their
    /// embedded copy — the invite is the contract.
    pub fn template_delete(&mut self, template_id: uuid::Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.0.spaces().assert_can_manage_members()?;
        let root_key = self.0.unlocked().root()?.as_bytes();
        let mut all = crate::vault::templates::load_templates(&self.0.path, root_key)?;
        let before = all.len();
        all.retain(|t| t.id != template_id);
        if all.len() == before {
            return Err(
                VaultError::InvalidOperation("That template no longer exists.".into()).into(),
            );
        }
        crate::vault::templates::save_templates(&self.0.path, root_key, &all)
    }

    /// Invite from a role template: the template's role must match the
    /// requested role (fail closed on divergence), and the template's
    /// grants are embedded in the invite at MINT time so approval
    /// applies exactly what the admin picked — even if the template is
    /// deleted before the joiner approves.
    /// Family-spaces §8: mint an invite carrying an inline template (the
    /// family default embeds Shared Read without a stored template). The
    /// same gates and validation as `invite_create_with_template`, with
    /// the grant structure resolved by the caller.
    pub fn invite_create_with_embedded_grants(
        &mut self,
        role: crate::vault::members::MemberRole,
        transport_username: Option<String>,
        embedded: crate::vault::templates::EmbeddedTemplate,
        minor: bool,
    ) -> Result<String, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.0.spaces().assert_can_manage_members()?;
        self.0.spaces().assert_invite_authority()?;
        // The same mint-time bound the stored-template path enforces at
        // approval: more grants than the cap in an invite means tampering.
        if embedded.grants.len() > crate::vault::templates::MAX_GRANTS_PER_TEMPLATE {
            return Err(VaultError::InvalidOperation(
                "That template has too many collection entries.".into(),
            )
            .into());
        }
        crate::vault::members::create_invite(
            &self.0.path,
            self.0.vault_id,
            role,
            None,
            transport_username,
            Some(embedded),
            minor,
        )
    }

    pub fn invite_create_with_template(
        &mut self,
        role: crate::vault::members::MemberRole,
        transport_username: Option<String>,
        template_id: uuid::Uuid,
    ) -> Result<String, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.0.spaces().assert_can_manage_members()?;
        self.0.spaces().assert_invite_authority()?;
        let templates = crate::vault::templates::load_templates(
            &self.0.path,
            self.0.unlocked().root()?.as_bytes(),
        )?;
        let template = templates
            .into_iter()
            .find(|t| t.id == template_id)
            .ok_or_else(|| {
                BaluardError::from(VaultError::InvalidOperation(
                    "That template no longer exists.".into(),
                ))
            })?;
        if template.role != role {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "The picked role does not match that template.".into(),
            )));
        }
        crate::vault::members::create_invite(
            &self.0.path,
            self.0.vault_id,
            role,
            None,
            transport_username,
            Some(crate::vault::templates::EmbeddedTemplate {
                name: template.name,
                grants: template.grants,
            }),
            false,
        )
    }

    /// Publish (or re-publish) one cipher into a recipient's outbox.
    /// The entry is sealed from the CURRENT cipher state, so calling
    /// this after an edit IS the live mirror. Attachments and password
    /// history are stripped (attachment bytes never travel; history is
    /// stale on arrival), mirroring packages.
    pub fn outbox_publish(
        &mut self,
        outbox_path: &std::path::Path,
        cipher_id: Uuid,
        contact: &crate::vault::contacts::ContactCard,
    ) -> Result<crate::vault::outbox::OutboxReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let card = self.as_view().contact_card_signed()?;
        let mut item = match self.0.ciphers().get_cipher(cipher_id)? {
            CipherRead::Decrypted(c) => crate::types::CipherInput::from_cipher(&c),
            CipherRead::Locked(_) => {
                return Err(VaultError::Locked.into());
            }
        };
        item.attachments.clear();
        item.password_history.clear();
        // View-only mirror: no passkey material travels (the embedded
        // encrypted blobs are useless to the recipient and private).
        PeerExchangeView::strip_fido2(&mut item);
        let report = crate::vault::outbox::publish_entry_with_hybrid(
            &self.0.path,
            outbox_path,
            &card,
            identity.signing_key(),
            &*self.as_view().outbox_key()?,
            cipher_id,
            &item,
            &contact.identity_signing_pubkey,
            &contact.identity_wrap_pubkey,
            contact.identity_hybrid_wrap_pubkey.as_deref(),
        )?;
        Ok(report)
    }

    /// Live-mirror tick: re-publish EVERY published entry from the
    /// current cipher state. Called best-effort after cipher CRUD (the
    /// daemon's COVER_MUTATION hook) and on the explicit resync route.
    /// Unchanged entries digest-match and cost nothing.
    pub fn outbox_resync_all(&mut self) -> Result<Vec<(Uuid, bool)>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let card = self.as_view().contact_card_signed()?;
        let key = self.as_view().outbox_key()?;
        // A trashed source is a deletion for mirror purposes: the
        // recipient must not keep serving stale bytes.
        let trashed: std::collections::HashSet<Uuid> =
            self.0.ciphers().list_trash_ids()?.into_iter().collect();
        let mut results = Vec::new();
        for record in crate::vault::outbox::load_owner_registry(&self.0.path, &key)? {
            let path = std::path::Path::new(&record.path);
            for pref in &record.published {
                if trashed.contains(&pref.cipher_id) {
                    let _ = crate::vault::outbox::unpublish_entry(
                        &self.0.path,
                        path,
                        &key,
                        pref.cipher_id,
                    );
                    results.push((pref.cipher_id, true));
                    continue;
                }
                let mut item = match self.0.ciphers().get_cipher(pref.cipher_id) {
                    Ok(CipherRead::Decrypted(c)) => crate::types::CipherInput::from_cipher(&c),
                    // Locked (trashed/locked) source: the entry must
                    // not keep serving stale bytes — unpublish it.
                    Ok(CipherRead::Locked(_)) => {
                        let _ = crate::vault::outbox::unpublish_entry(
                            &self.0.path,
                            path,
                            &key,
                            pref.cipher_id,
                        );
                        results.push((pref.cipher_id, true));
                        continue;
                    }
                    // Purged (hard-deleted) source: get_cipher errors
                    // CipherNotFound — the mirror must unpublish, not
                    // abort (a purge would otherwise wedge every later
                    // resync on this outbox).
                    Err(e) if matches!(&e, BaluardError::Vault(VaultError::CipherNotFound(_))) => {
                        let _ = crate::vault::outbox::unpublish_entry(
                            &self.0.path,
                            path,
                            &key,
                            pref.cipher_id,
                        );
                        results.push((pref.cipher_id, true));
                        continue;
                    }
                    Err(e) => return Err(e),
                };
                item.attachments.clear();
                item.password_history.clear();
                PeerExchangeView::strip_fido2(&mut item);
                let report = match crate::vault::outbox::publish_entry_with_hybrid(
                    &self.0.path,
                    path,
                    &card,
                    identity.signing_key(),
                    &key,
                    pref.cipher_id,
                    &item,
                    &record.recipient_signing_pub,
                    &record.recipient_wrap_pub,
                    record.recipient_hybrid_wrap_pub.as_deref(),
                ) {
                    Ok(report) => report,
                    // One broken outbox (unmounted drive, stale lock)
                    // must not starve every later resync: report the
                    // miss and keep going.
                    Err(e) => {
                        eprintln!(
                            "warning: outbox resync: publish {} failed: {e}",
                            pref.cipher_id
                        );
                        results.push((pref.cipher_id, false));
                        continue;
                    }
                };
                results.push((pref.cipher_id, report.committed));
            }
        }
        Ok(results)
    }

    /// Remove one published entry from a recipient's outbox
    /// (source-deleted → entry unpublished).
    pub fn outbox_unpublish(
        &mut self,
        outbox_path: &std::path::Path,
        cipher_id: Uuid,
    ) -> Result<crate::vault::outbox::OutboxReport, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::outbox::unpublish_entry(
            &self.0.path,
            outbox_path,
            &*self.as_view().outbox_key()?,
            cipher_id,
        )
    }

    /// Revoke a whole outbox: unpublish everything, drop the keywrap,
    /// forget the record. Provider seat removal is the runtime's job.
    pub fn outbox_revoke(&mut self, outbox_path: &std::path::Path) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::outbox::revoke_outbox(
            &self.0.path,
            outbox_path,
            &*self.as_view().outbox_key()?,
        )
    }

    /// Recipient side: link an outbox folder (view-only; nothing is
    /// imported — reads resolve live against the folder).
    pub fn outbox_link(
        &mut self,
        outbox_path: &std::path::Path,
    ) -> Result<crate::vault::outbox::OutboxLink, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        crate::vault::outbox::link_outbox(
            &self.0.path,
            &*self.as_view().outbox_key()?,
            identity,
            outbox_path,
        )
    }

    pub fn outbox_forget(&mut self, outbox_id: Uuid) -> Result<(), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::outbox::forget_link(&self.0.path, &*self.as_view().outbox_key()?, outbox_id)
    }
}

impl<'a> PeerExchangeView<'a> {
    pub(crate) fn contacts_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        crate::crypto::hkdf_derive::derive_contacts_key(&self.0.unlocked().meta_ikm())
            .map_err(BaluardError::from)
    }

    pub(crate) fn load_contacts(
        &self,
    ) -> Result<Vec<crate::vault::contacts::ContactEntry>, BaluardError> {
        crate::vault::contacts::load_contacts(&self.0.path, &*self.contacts_key()?)
    }

    pub(crate) fn save_contacts(
        &self,
        entries: &[crate::vault::contacts::ContactEntry],
    ) -> Result<(), BaluardError> {
        crate::vault::contacts::save_contacts(&self.0.path, &*self.contacts_key()?, entries)
    }

    /// S2: this vault member's identity-signed contact card (card v2,
    /// carries the X25519 wrap pubkey so item packages can be sent to
    /// it). Requires the identity to be available on this device.
    pub fn contact_card_signed(
        &self,
    ) -> Result<crate::vault::contacts::SignedContactCard, BaluardError> {
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let vk_hex = hex::encode(identity.signing_key().verifying_key().as_bytes());
        let wrap_hex = hex::encode(identity.wrapping_pub_bytes());
        let display_name = self
            .0
            .load_profile()
            .ok()
            .and_then(|p| p.display_name)
            .unwrap_or_else(|| "unnamed".into());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        crate::vault::contacts::SignedContactCard::sign(
            &display_name,
            &vk_hex,
            &wrap_hex,
            None,
            now,
            identity.signing_key(),
        )
    }

    /// S1a-3: export this vault member's identity-signed contact card
    /// (out-of-band code). Requires the identity to be available on this
    /// device.
    pub fn contact_card_create(&self) -> Result<String, BaluardError> {
        let card = self.contact_card_signed()?;
        let code_bytes = serde_json::to_vec(&card)
            .map_err(|e| VaultError::Metadata(format!("encode card: {e}")))?;
        Ok(base64::engine::general_purpose::URL_SAFE.encode(code_bytes))
    }

    /// S2 IS-3: export a cipher as a one-shot item package, HPKE-wrapped
    /// to the recipient contact's identity wrap pubkey. The copy is
    /// inert: no live link, cannot be un-shared (the pre-send UI states
    /// this). Attachments, history, and vault-specific state do not travel.
    pub fn export_item_package(
        &self,
        cipher_id: Uuid,
        contact: &crate::vault::contacts::ContactCard,
    ) -> Result<Vec<u8>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let recipient_wrap: [u8; 32] = hex::decode(&contact.identity_wrap_pubkey)
            .map_err(|_| {
                VaultError::InvalidOperation(
                    "this contact's card has no sharing key: ask them to share their card again"
                        .into(),
                )
            })?
            .try_into()
            .map_err(|_| {
                VaultError::InvalidOperation(
                    "this contact's card has no sharing key: ask them to share their card again"
                        .into(),
                )
            })?;

        let cipher = match self.0.ciphers().get_cipher(cipher_id)? {
            crate::vault::handle::CipherRead::Decrypted(c) => *c,
            crate::vault::handle::CipherRead::Locked(_) => {
                return Err(VaultError::Locked.into());
            }
        };
        let mut item = crate::types::CipherInput::from_cipher(&cipher);
        // Attachment bytes, history, and vault-specific pointers do not travel:
        // the recipient gets the item data only as a fresh entry.
        item.attachments.clear();
        item.password_history.clear();
        item.folder_id = None;
        item.archived = false;
        item.created_at = None;
        // Sharing-posture symmetry with the outbox: a one-shot package
        // must never carry a live passkey private key. A recipient who
        // needs the passkey re-registers it on their own device.
        Self::strip_fido2(&mut item);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let recipient_hybrid_wrap = match contact
            .identity_hybrid_wrap_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(h) => Some(
                super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(|| {
                    VaultError::InvalidOperation(
                        "this contact's card has an invalid post-quantum sharing key".into(),
                    )
                })?,
            ),
            None => None,
        };
        let sender_card = self.contact_card_signed()?;
        crate::vault::packages::seal_package_with_hybrid(
            sender_card,
            now,
            item,
            &recipient_wrap,
            recipient_hybrid_wrap.as_deref(),
            identity.signing_key(),
        )
    }

    /// S2 IS-6: pull the revealable fields out of a Login cipher.
    /// Only Login ciphers reveal: the field set is login-shaped (url,
    /// username, password, TOTP opt-in).
    fn reveal_fields_from_cipher(
        cipher: &crate::types::Cipher,
        include_totp: bool,
    ) -> Result<crate::vault::reveals::RevealFields, BaluardError> {
        let crate::types::CipherKind::Login(login) = &cipher.kind else {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "Only logins can be shared as a reveal.".into(),
            )));
        };
        Ok(crate::vault::reveals::RevealFields {
            url: login.uris.first().map(|u| u.uri.clone()),
            username: login.username.clone(),
            password: login.password.clone(),
            totp_uri: if include_totp {
                login.totp_uri.clone()
            } else {
                None
            },
        })
    }

    fn checked_reveal_expiry(expires_at: u64) -> Result<(), BaluardError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if expires_at <= now {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "Pick an expiry date in the future.".into(),
            )));
        }
        Ok(())
    }

    /// S2 IS-6 contact-key flavor: seal the reveal fields of a Login
    /// cipher to a contact card's wrap pubkey (Level 1 trust).
    pub fn export_contact_reveal(
        &self,
        cipher_id: Uuid,
        contact: &crate::vault::contacts::ContactCard,
        expires_at: u64,
        include_totp: bool,
    ) -> Result<Vec<u8>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        Self::checked_reveal_expiry(expires_at)?;
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let recipient_wrap: [u8; 32] = hex::decode(&contact.identity_wrap_pubkey)
            .map_err(|_| {
                VaultError::InvalidOperation(
                    "this contact's card has no sharing key: ask them to share their card again"
                        .into(),
                )
            })?
            .try_into()
            .map_err(|_| {
                VaultError::InvalidOperation(
                    "this contact's card has no sharing key: ask them to share their card again"
                        .into(),
                )
            })?;
        let cipher = match self.0.ciphers().get_cipher(cipher_id)? {
            crate::vault::handle::CipherRead::Decrypted(c) => *c,
            crate::vault::handle::CipherRead::Locked(_) => {
                return Err(VaultError::Locked.into());
            }
        };
        let recipient_hybrid_wrap = match contact
            .identity_hybrid_wrap_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(h) => Some(
                super::pq_ratchet::decode_hybrid_pubkey_hex(h).ok_or_else(|| {
                    VaultError::InvalidOperation(
                        "this contact's card has an invalid post-quantum sharing key".into(),
                    )
                })?,
            ),
            None => None,
        };
        let fields = Self::reveal_fields_from_cipher(&cipher, include_totp)?;
        let sender_card = self.contact_card_signed()?;
        crate::vault::reveals::seal_contact_reveal_with_hybrid(
            sender_card,
            identity.signing_key(),
            &cipher.name,
            &fields,
            expires_at,
            &recipient_wrap,
            recipient_hybrid_wrap.as_deref(),
        )
    }

    /// S2 IS-6 passphrase-guest flavor: seal the reveal fields of a
    /// Login cipher under an app-generated passphrase (Level 0). The
    /// passphrase travels by voice, never beside the file.
    pub fn export_guest_reveal(
        &self,
        cipher_id: Uuid,
        expires_at: u64,
        include_totp: bool,
    ) -> Result<(Vec<u8>, String), BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        // §6.5 guest_enabled, flipped 2026-10-03 by product decision: guest
        // sharing is OFF by default — only Some(true) opens the guest door
        // for NEW reveals. Already-created reveal files stay openable until
        // expiry — they are self-contained and carried by the recipient.
        if self.0.get_settings()?.guest_enabled != Some(true) {
            return Err(BaluardError::from(VaultError::InvalidOperation(
                "Guest sharing is turned off for this space.".into(),
            )));
        }
        Self::checked_reveal_expiry(expires_at)?;
        let cipher = match self.0.ciphers().get_cipher(cipher_id)? {
            crate::vault::handle::CipherRead::Decrypted(c) => *c,
            crate::vault::handle::CipherRead::Locked(_) => {
                return Err(VaultError::Locked.into());
            }
        };
        let fields = Self::reveal_fields_from_cipher(&cipher, include_totp)?;
        crate::vault::reveals::seal_guest_reveal(&cipher.name, &fields, expires_at)
    }

    /// S2 IS-6: open a contact-key reveal with this vault's identity
    /// (the recipient side). Never mutates the vault.
    pub fn open_contact_reveal(
        &self,
        reveal_bytes: &[u8],
    ) -> Result<crate::vault::reveals::OpenedReveal, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let identity = self.0.identity().ok_or_else(|| {
            VaultError::InvalidOperation("identity not available on this device".into())
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        crate::vault::reveals::open_contact_reveal(reveal_bytes, identity, now)
    }

    /// S1a-3: address book contents (People screen, thin).
    pub fn contacts_list(&self) -> Result<Vec<crate::vault::contacts::ContactEntry>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        self.load_contacts()
    }

    // ── S2 IS-4b: per-recipient outboxes (live mirror) ──

    pub(crate) fn outbox_key(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, BaluardError> {
        crate::crypto::hkdf_derive::derive_outbox_key(self.0.unlocked().root()?.as_bytes())
            .map_err(BaluardError::from)
    }

    /// S3-4: role templates — named presets bundling a vault role plus
    /// collection grants, applied at invite time (see templates.rs).
    pub fn templates_list(
        &self,
    ) -> Result<Vec<crate::vault::templates::RoleTemplate>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::templates::load_templates(&self.0.path, self.0.unlocked().root()?.as_bytes())
    }

    /// Mirror hygiene shared by publish and resync: view-only reads never
    /// need passkey material, so the embedded credentials are stripped
    /// before an item is sealed into any outbox.
    fn strip_fido2(item: &mut crate::types::CipherInput) {
        if let crate::types::CipherKind::Login(ref mut login) = item.kind {
            login.fido2_credentials = None;
        }
    }

    /// The owner's outbox records (which folder belongs to whom, what
    /// is published, the dirty-check digests).
    pub fn outbox_list(&self) -> Result<Vec<crate::vault::outbox::OwnerOutbox>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::outbox::load_owner_registry(&self.0.path, &*self.outbox_key()?)
    }

    pub fn outbox_links(&self) -> Result<Vec<crate::vault::outbox::OutboxLink>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        crate::vault::outbox::load_links(&self.0.path, &*self.outbox_key()?)
    }

    /// Read one shared entry from a linked outbox (view-only; the item
    /// is NOT imported). Sender name comes from the verified card.
    pub fn outbox_read(
        &self,
        outbox_id: Uuid,
        cipher_id: Uuid,
    ) -> Result<crate::vault::outbox::OpenedEntry, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let key = self.outbox_key()?;
        let mut links = crate::vault::outbox::load_links(&self.0.path, &*key)?;
        let link = links
            .iter_mut()
            .find(|l| l.outbox_id == outbox_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("that shared folder is not linked anymore".into())
            })?;
        let path = std::path::PathBuf::from(&link.path);
        let (entry, changed) =
            crate::vault::outbox::open_entry_pinned(&path, link, cipher_id)?;
        if changed {
            crate::vault::outbox::save_links(&self.0.path, &*key, &links)?;
        }
        Ok(entry)
    }

    /// List the entries of one linked outbox (view-only).
    pub fn outbox_list_entries(
        &self,
        outbox_id: Uuid,
    ) -> Result<Vec<crate::vault::outbox::OpenedEntry>, BaluardError> {
        if !self.0.is_unlocked() {
            return Err(VaultError::Locked.into());
        }
        let key = self.outbox_key()?;
        let mut links = crate::vault::outbox::load_links(&self.0.path, &*key)?;
        let link = links
            .iter_mut()
            .find(|l| l.outbox_id == outbox_id)
            .ok_or_else(|| {
                VaultError::InvalidOperation("that shared folder is not linked anymore".into())
            })?;
        let path = std::path::PathBuf::from(&link.path);
        let (entries, changed) = crate::vault::outbox::list_entries_pinned(&path, link)?;
        if changed {
            crate::vault::outbox::save_links(&self.0.path, &*key, &links)?;
        }
        Ok(entries)
    }
}
