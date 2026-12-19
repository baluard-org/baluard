//! Credential store backed by Baluard's decrypted cipher envelopes.
//!
//! Implements `passkey_authenticator::CredentialStore` so the passkey-rs
//! Client can look up, save, and update passkey credentials.
//!
//! Uses `Arc<Mutex<>>` internally so the daemon can extract ceremony
//! results (new credential or counter update) after the passkey-rs
//! `Client::register()` / `Client::authenticate()` call completes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine;
use coset::CborSerializable;
use passkey::authenticator::{CredentialStore, DiscoverabilitySupport, StoreInfo};
use passkey::types::{
    Passkey,
    ctap2::{
        StatusCode,
        make_credential::{Options, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity},
    },
    webauthn::PublicKeyCredentialDescriptor,
};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::types::{Cipher, CipherKind, PasskeyData};

/// A passkey item that the `passkey-rs` authenticator can use,
/// tagged with its Baluard cipher ID for write-back.
#[derive(Clone, Debug)]
pub struct BaluardPasskeyItem {
    /// The passkey-rs native passkey.
    pub passkey: Passkey,
    /// Baluard cipher UUID.
    pub cipher_id: Uuid,
}

/// Read-only snapshot of passkey ciphers from the vault.
/// The daemon constructs this from decrypted ciphers before each ceremony.
pub struct PasskeyIndex {
    /// credential_id bytes → (Passkey, PasskeyData, cipher_id)
    entries: HashMap<Vec<u8>, (Passkey, PasskeyData, Uuid)>,
}

impl PasskeyIndex {
    /// Build from decrypted ciphers. Skips imported BW passkeys
    /// (private_key_missing) and malformed entries.
    pub fn from_ciphers(ciphers: &[Cipher]) -> Self {
        Self::from_cipher_refs(ciphers.iter())
    }

    /// Build from a slice of boxed ciphers (convenience for daemon).
    pub fn from_boxed_ciphers(ciphers: &[Box<Cipher>]) -> Self {
        Self::from_cipher_refs(ciphers.iter().map(|b| b.as_ref()))
    }

    fn from_cipher_refs<'a, I: Iterator<Item = &'a Cipher>>(iter: I) -> Self {
        let mut entries = HashMap::new();
        for cipher in iter {
            if let CipherKind::Login(data) = &cipher.kind
                && let Some(ref fido2_list) = data.fido2_credentials
            {
                for data in fido2_list {
                    if data.private_key_missing || data.private_key.is_none() {
                        continue;
                    }
                    let cred_id = match base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(&data.credential_id)
                    {
                        Ok(b) => b,
                        Err(_) => continue,
                    };
                    let pk = match passkey_data_to_passkey(data) {
                        Some(pk) => pk,
                        None => continue,
                    };
                    entries.insert(cred_id, (pk, data.clone(), cipher.id));
                }
            }
        }
        Self { entries }
    }

    /// All entries for a given RP (for discoverable credential queries).
    pub fn by_rp(&self, rp_id: &str) -> Vec<&(Passkey, PasskeyData, Uuid)> {
        self.entries
            .values()
            .filter(|(pk, _, _)| pk.rp_id == rp_id)
            .collect()
    }

    /// All entries.
    pub fn entries(&self) -> &HashMap<Vec<u8>, (Passkey, PasskeyData, Uuid)> {
        &self.entries
    }

    /// A single-entry index. Provider assertions pin the ceremony to the
    /// user's selected credential so the authenticator cannot serve any other
    /// vault entry.
    pub fn single(pk: Passkey, data: PasskeyData, cipher_id: Uuid) -> Self {
        let mut entries = HashMap::new();
        entries.insert(pk.credential_id.to_vec(), (pk, data, cipher_id));
        Self { entries }
    }
}

/// Wipe the COSE private scalar (label -4) from a `passkey-rs` `Passkey`
/// before drop (`passkey_types::Passkey` has no `Drop` implementation).
pub(crate) fn zeroize_passkey(pk: &mut Passkey) {
    for (label, value) in &mut pk.key.params {
        if matches!(label, coset::Label::Int(-4))
            && let coset::cbor::Value::Bytes(bytes) = value
        {
            bytes.zeroize();
        }
    }
    pk.key.params.clear();
}

/// Convert `PasskeyData` → `passkey_types::Passkey`.
pub(crate) fn passkey_data_to_passkey(data: &PasskeyData) -> Option<Passkey> {
    let private_key_bytes = data.private_key.as_ref()?;
    let cose_key = coset::CoseKey::from_slice(private_key_bytes).ok()?;
    let credential_id = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&data.credential_id)
        .ok()?
        .into();

    Some(Passkey {
        key: cose_key,
        credential_id,
        rp_id: data.rp_id.clone(),
        user_handle: data.user_handle.clone().map(Into::into),
        username: data.user_name.clone(),
        user_display_name: data.user_display_name.clone(),
        counter: Some(data.counter),
        extensions: Default::default(),
    })
}

/// Convert a `passkey_types::Passkey` (from ceremony result) to `PasskeyData`
/// for vault storage. The private COSE key stays in private_key; key_value
/// carries the public COSE key without its private scalar.
pub fn passkey_to_passkey_data(pk: &Passkey, rp_name: Option<&str>) -> Option<PasskeyData> {
    let private_key = pk.key.clone().to_vec().ok()?;
    let credential_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&*pk.credential_id);
    // IPC and exports carry the public COSE key only; the private scalar stays
    // encrypted in the vault and is used solely by the ceremony path.
    let mut public_key = coset::CoseKey::from_slice(&private_key).ok()?;
    public_key
        .params
        .retain(|(label, _)| !matches!(label, coset::Label::Int(-4)));
    let public_key = public_key.to_vec().ok()?;
    let key_value = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_key);

    Some(PasskeyData {
        rp_id: pk.rp_id.clone(),
        rp_name: rp_name.map(|s| s.to_string()),
        credential_id,
        key_type: "public-key".to_string(),
        key_algorithm: "ECDSA".to_string(),
        key_curve: "P-256".to_string(),
        key_value,
        user_handle: pk.user_handle.as_ref().map(|h| h.to_vec()),
        user_name: pk.username.clone(),
        user_display_name: pk.user_display_name.clone(),
        private_key: Some(private_key),
        counter: pk.counter.unwrap_or(0),
        aaguid: Uuid::nil(), // Self-attestation (empty AAGUID)
        creation_date: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        private_key_missing: false,
        prf_key: None,
        linked_login_id: None,
        name: None,
    })
}

// ── Inner store (shared behind Arc<Mutex>) ──

struct StoreInner {
    credentials: HashMap<Vec<u8>, Passkey>,
    /// New credentials saved during this ceremony (registration).
    new_credentials: Vec<Passkey>,
    /// Counter updates during this ceremony (credential_id → new counter).
    counter_updates: HashMap<Vec<u8>, u32>,
}

/// In-memory credential store for a single ceremony.
///
/// Built from the vault's passkey index. Uses `Arc<Mutex<>>` internally
/// so the daemon can extract ceremony results after the passkey-rs
/// `Client::register()` / `Client::authenticate()` call completes.
///
/// Clone shares the underlying data — keep a clone for post-ceremony
/// extraction, move the original into the passkey-rs `Authenticator`.
pub struct BaluardCredentialStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl Clone for BaluardCredentialStore {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl BaluardCredentialStore {
    pub fn from_index(index: &PasskeyIndex) -> Self {
        let credentials = index
            .entries()
            .iter()
            .map(|(id, (pk, _, _))| (id.clone(), pk.clone()))
            .collect();
        Self {
            inner: Arc::new(Mutex::new(StoreInner {
                credentials,
                new_credentials: Vec::new(),
                counter_updates: HashMap::new(),
            })),
        }
    }

    /// Create an empty store (for registration with no existing passkeys).
    pub fn empty() -> Self {
        Self {
            inner: Arc::new(Mutex::new(StoreInner {
                credentials: HashMap::new(),
                new_credentials: Vec::new(),
                counter_updates: HashMap::new(),
            })),
        }
    }

    /// Extract and clear new credentials saved during ceremony.
    /// Call after `client.register()` to get the new passkey(s).
    pub fn take_new_credentials(&self) -> Vec<Passkey> {
        std::mem::take(
            &mut self
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .new_credentials,
        )
    }

    /// Extract and clear counter updates from ceremony.
    /// Call after `client.authenticate()` to get updated counters.
    pub fn take_counter_updates(&self) -> HashMap<Vec<u8>, u32> {
        std::mem::take(
            &mut self
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .counter_updates,
        )
    }
}

impl Drop for BaluardCredentialStore {
    fn drop(&mut self) {
        // Best-effort: clear key material. Only effective when this is
        // the last Arc reference. Otherwise the Mutex is still shared.
        if let Ok(mut inner) = self.inner.lock() {
            for pk in inner.credentials.values_mut() {
                zeroize_passkey(pk);
            }
            for pk in &mut inner.new_credentials {
                zeroize_passkey(pk);
            }
            inner.credentials.clear();
            inner.new_credentials.clear();
            inner.counter_updates.clear();
        }
    }
}

#[async_trait]
impl CredentialStore for BaluardCredentialStore {
    type PasskeyItem = Passkey;

    async fn find_credentials(
        &self,
        ids: Option<&[PublicKeyCredentialDescriptor]>,
        rp_id: &str,
        _user_handle: Option<&[u8]>,
    ) -> Result<Vec<Passkey>, StatusCode> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut results: Vec<Passkey> = Vec::new();
        match ids {
            Some(descriptors) => {
                for desc in descriptors {
                    if let Some(pk) = inner.credentials.get(&*desc.id)
                        && pk.rp_id == rp_id
                    {
                        results.push(pk.clone());
                    }
                }
            }
            None => {
                for pk in inner.credentials.values() {
                    if pk.rp_id == rp_id {
                        results.push(pk.clone());
                    }
                }
            }
        }
        Ok(results)
    }

    async fn save_credential(
        &mut self,
        cred: Passkey,
        _user: PublicKeyCredentialUserEntity,
        _rp: PublicKeyCredentialRpEntity,
        _options: Options,
    ) -> Result<(), StatusCode> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.new_credentials.push(cred.clone());
        inner.credentials.insert(cred.credential_id.to_vec(), cred);
        Ok(())
    }

    async fn update_credential(&mut self, cred: &Passkey) -> Result<(), StatusCode> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let new_counter = cred.counter.unwrap_or(0);
        inner
            .counter_updates
            .insert(cred.credential_id.to_vec(), new_counter);
        inner
            .credentials
            .insert(cred.credential_id.to_vec(), cred.clone());
        Ok(())
    }

    async fn get_info(&self) -> StoreInfo {
        StoreInfo {
            discoverability: DiscoverabilitySupport::Full,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Cipher, CipherKind, LoginData};
    use uuid::Uuid;

    fn make_cipher_without_passkey(name: &str) -> Cipher {
        Cipher {
            id: Uuid::new_v4(),
            name: name.to_string(),
            folder_id: None,
            kind: CipherKind::Login(LoginData {
                username: Some("u".into()),
                password: Some("p".into()),
                uris: vec![],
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
            key_epoch: 1,
            update_seq: 1,
            tier: crate::types::Tier::S,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
        }
    }

    fn make_cipher_with_missing_passkey(name: &str) -> Cipher {
        // A cipher whose passkey is private_key_missing=true. PasskeyIndex
        // must skip it even though fido2_credentials is Some(non-empty).
        let mut c = make_cipher_without_passkey(name);
        if let CipherKind::Login(ref mut d) = c.kind {
            d.fido2_credentials = Some(vec![PasskeyData {
                rp_id: "example.com".into(),
                rp_name: Some("Example".into()),
                credential_id: "ignored".into(),
                key_type: "public-key".into(),
                key_algorithm: "ECDSA".into(),
                key_curve: "P-256".into(),
                key_value: "ignored".into(),
                user_handle: Some(vec![1, 2, 3]),
                user_name: Some("u".into()),
                user_display_name: None,
                private_key: Some(vec![0u8; 32]),
                counter: 0,
                aaguid: Uuid::nil(),
                creation_date: 1_700_000_000,
                private_key_missing: true, // <- the gate
                prf_key: None,
                linked_login_id: None,
                name: None,
            }]);
        }
        c
    }

    #[test]
    fn stored_key_value_contains_only_public_cose_material() {
        let key = coset::CoseKeyBuilder::new_ec2_priv_key(
            coset::iana::EllipticCurve::P_256,
            vec![1; 32],
            vec![2; 32],
            vec![3; 32],
        )
        .build();
        let passkey = Passkey {
            key,
            credential_id: vec![1, 2, 3, 4].into(),
            rp_id: "example.com".into(),
            user_handle: None,
            username: None,
            user_display_name: None,
            counter: Some(0),
            extensions: Default::default(),
        };

        let data = passkey_to_passkey_data(&passkey, None).unwrap();
        let private = data.private_key.clone().unwrap();
        let public = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&data.key_value)
            .unwrap();
        assert_ne!(public, private, "key_value leaked the private COSE key");
        let cose = coset::CoseKey::from_slice(&public).unwrap();
        assert!(
            !cose
                .params
                .iter()
                .any(|(label, _)| matches!(label, coset::Label::Int(-4))),
            "key_value retained the private scalar"
        );
        for coordinate in [-2, -3] {
            assert!(
                cose.params.iter().any(
                    |(label, _)| matches!(label, coset::Label::Int(value) if *value == coordinate)
                ),
                "public coordinate {coordinate} is missing"
            );
        }
    }

    #[test]
    fn passkey_index_from_empty_ciphers_is_empty() {
        let index = PasskeyIndex::from_ciphers(&[]);
        assert!(index.entries().is_empty());
    }

    #[test]
    fn passkey_index_skips_login_without_passkey() {
        let c = make_cipher_without_passkey("Plain Login");
        let index = PasskeyIndex::from_ciphers(&[c]);
        assert!(index.entries().is_empty());
    }

    #[test]
    fn passkey_index_skips_private_key_missing() {
        // Even though fido2_credentials is present, the gate
        // `private_key_missing == true` must drop it.
        let c = make_cipher_with_missing_passkey("Imported");
        let index = PasskeyIndex::from_ciphers(&[c]);
        assert!(
            index.entries().is_empty(),
            "imported passkey (private_key_missing=true) was not skipped"
        );
    }

    #[test]
    fn passkey_index_by_rp_with_no_match_returns_empty() {
        // Empty index -> no RP -> empty result.
        let index = PasskeyIndex::from_ciphers(&[]);
        let by_rp = index.by_rp("github.com");
        assert!(by_rp.is_empty());
    }

    #[test]
    fn credential_store_empty_starts_with_no_credentials() {
        let store = BaluardCredentialStore::empty();
        assert!(store.take_new_credentials().is_empty());
        assert!(store.take_counter_updates().is_empty());
    }

    #[test]
    fn credential_store_take_new_credentials_clears_state() {
        let store = BaluardCredentialStore::empty();
        // First call returns nothing (empty).
        assert!(store.take_new_credentials().is_empty());
        // Second call also returns nothing (already cleared).
        assert!(store.take_new_credentials().is_empty());
    }

    #[test]
    fn credential_store_take_counter_updates_clears_state() {
        let store = BaluardCredentialStore::empty();
        assert!(store.take_counter_updates().is_empty());
        // Re-take yields empty state (not stale).
        let again = store.take_counter_updates();
        assert!(again.is_empty());
    }
}
