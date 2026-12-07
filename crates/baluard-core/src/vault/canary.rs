//! Canary creation and verification helpers.
//!
//! Shared by vault creation, key rotation, and password change.
//! Eliminates copy-paste of HKDF derivation + AEAD envelope construction.

use hkdf::Hkdf;
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::BaluardError;
use crate::keys::hierarchy::RootKey;
use crate::types::EnvelopeHeader;
use crate::{ALG_AES_256_GCM, BALUARD_VERSION};

// ── RK Canary ──

/// Domain-separated HKDF info string for Root Key canary key derivation.
const RK_CANARY_INFO: &[u8] = b"baluard-rk-canary-v1";
/// Expected plaintext inside the RK canary envelope.
const RK_CANARY_PT: &[u8] = b"baluard-rk-ok";
/// AAD used for the RK canary envelope.
const RK_CANARY_AAD: &[u8] = b"baluard-rk-canary-v1";

/// Derive a canary-specific key from a Root Key via HKDF-SHA256.
pub fn derive_rk_canary_key(root_key: &RootKey) -> zeroize::Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha256>::new(None, root_key.as_bytes());
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hkdf.expand(RK_CANARY_INFO, &mut *key)
        .expect("32 bytes is valid for HKDF-SHA256");
    key
}

/// Create an encrypted RK canary envelope.
///
/// Returns the serialized envelope bytes ready to write to `meta/rk-canary.enc`.
/// The caller is responsible for zeroizing the returned key if needed.
pub fn create_rk_canary(
    root_key: &RootKey,
    vault_id: Uuid,
    epoch: u64,
) -> Result<Vec<u8>, BaluardError> {
    create_rk_canary_with_version(BALUARD_VERSION, root_key, vault_id, epoch)
}

/// Create an encrypted RK canary envelope with an explicit format version.
pub fn create_rk_canary_with_version(
    version: u8,
    root_key: &RootKey,
    vault_id: Uuid,
    epoch: u64,
) -> Result<Vec<u8>, BaluardError> {
    let _ = vault_id;
    let canary_key = derive_rk_canary_key(root_key);

    let nonce = crate::crypto::aead::build_random_nonce();
    let header = EnvelopeHeader {
        version,
        alg_id: ALG_AES_256_GCM,
        key_epoch: epoch,
        update_seq: 0,
        tier: None,
    };
    let envelope =
        crate::crypto::aead::encrypt(&canary_key, RK_CANARY_PT, RK_CANARY_AAD, &nonce, header)?;

    crate::vault::envelope::serialize(&envelope).map_err(Into::into)
}

/// Verify a Root Key against an RK canary envelope.
///
/// Decrypts the envelope and checks the plaintext matches `RK_CANARY_PT`.
pub fn verify_rk_canary(root_key: &RootKey, canary_bytes: &[u8]) -> Result<(), BaluardError> {
    let canary_key = derive_rk_canary_key(root_key);
    let envelope = crate::vault::envelope::deserialize(canary_bytes)?;
    let pt = crate::crypto::aead::decrypt(&canary_key, &envelope);
    let pt =
        pt.map_err(|_| crate::error::VaultError::Corrupt("root key verification failed".into()))?;
    if pt.as_slice() != RK_CANARY_PT {
        return Err(crate::error::VaultError::Corrupt(
            "root key verification failed (plaintext mismatch)".into(),
        )
        .into());
    }
    Ok(())
}

// ── KEK Canary ──

/// Expected plaintext inside the KEK canary envelope.
const KEK_CANARY_PT: &[u8] = b"baluard-kek-ok";
/// AAD used for the KEK canary envelope.
const KEK_CANARY_AAD: &[u8] = b"baluard-kek-canary-v1";

/// Create an encrypted KEK canary envelope.
///
/// Encrypts the canary plaintext with the session key derived from KEK.
/// Returns serialized envelope bytes for `meta/kek-canary.enc`.
pub fn create_kek_canary(session_key: &[u8; 32], vault_id: Uuid) -> Result<Vec<u8>, BaluardError> {
    let _ = vault_id;
    let nonce = crate::crypto::aead::build_random_nonce();
    let header = EnvelopeHeader {
        version: BALUARD_VERSION,
        alg_id: ALG_AES_256_GCM,
        key_epoch: 0,
        update_seq: 0,
        tier: None,
    };
    let envelope =
        crate::crypto::aead::encrypt(session_key, KEK_CANARY_PT, KEK_CANARY_AAD, &nonce, header)?;
    crate::vault::envelope::serialize(&envelope).map_err(Into::into)
}

/// Verify a KEK/session key against a KEK canary envelope.
///
/// Returns `Ok(())` if decryption succeeds and plaintext matches.
pub fn verify_kek_canary(session_key: &[u8; 32], canary_bytes: &[u8]) -> Result<(), BaluardError> {
    let envelope = crate::vault::envelope::deserialize(canary_bytes)?;
    let pt = crate::crypto::aead::decrypt(session_key, &envelope)
        .map_err(|_| crate::error::VaultError::PasswordMismatch)?;
    if pt.as_slice() != KEK_CANARY_PT {
        return Err(crate::error::VaultError::PasswordMismatch.into());
    }
    Ok(())
}

pub(crate) fn verify_member_unlock_canary(
    vault_path: &std::path::Path,
    device_id: Uuid,
    master_password: &str,
) -> Result<(), BaluardError> {
    let member =
        crate::vault::members::load_member_unlock(vault_path, device_id)?.ok_or_else(|| {
            BaluardError::Vault(crate::error::VaultError::Corrupt(
                "member unlock device mismatch".into(),
            ))
        })?;
    let canary = hex::decode(&member.kek_canary).map_err(|_| {
        BaluardError::Vault(crate::error::VaultError::Corrupt("member canary".into()))
    })?;
    let kek = crate::crypto::kdf::derive_kek(master_password, &member.kdf_params)?;
    let session_key = crate::crypto::hkdf_derive::derive_session_key(&kek)?;
    verify_kek_canary(&session_key, &canary)
}

/// Canary-only master-password proof against a vault directory. Works on
/// LOCKED vaults: it needs only `meta/kdf-params.json` and
/// `meta/kek-canary.enc` on disk, never an open session. This is the
/// honest oracle for destructive-operation gates (vault delete, remote
/// repo removal) where requiring a full unlock would be the wrong shape.
/// Wrong passwords are the caller's rate-limit business.
pub fn verify_master_password_at(
    vault_path: &std::path::Path,
    master_password: &str,
) -> Result<(), BaluardError> {
    let member_unlock_path = vault_path.join("meta/member-unlock.json");
    if member_unlock_path.exists() {
        let device_id = crate::vault::handle::VaultHandle::find_device_id(vault_path)?;
        return verify_member_unlock_canary(vault_path, device_id, master_password).map_err(|e| {
            match e {
                BaluardError::Vault(crate::error::VaultError::PasswordMismatch) => {
                    BaluardError::Crypto(crate::error::CryptoError::DecryptFailed(
                        "master password incorrect".into(),
                    ))
                }
                other => other,
            }
        });
    }
    derive_verified_kek_at(vault_path, master_password).map(|_| ())
}

/// Derive and verify the 256-bit KEK against `meta/kek-canary.enc`.
pub fn derive_verified_kek_at(
    vault_path: &std::path::Path,
    master_password: &str,
) -> Result<Zeroizing<[u8; 32]>, BaluardError> {
    let password = Zeroizing::new(master_password.to_string());
    let kdf_json =
        std::fs::read_to_string(vault_path.join("meta/kdf-params.json")).map_err(|e| {
            BaluardError::Io(std::io::Error::new(
                e.kind(),
                format!("reading kdf params: {e}"),
            ))
        })?;
    let kdf_params = crate::crypto::kdf::parse_kdf_params(&kdf_json)?;
    let kek = crate::crypto::kdf::derive_kek(&password, &kdf_params)?;
    let session_key = crate::crypto::hkdf_derive::derive_session_key(&kek)?;
    let canary = std::fs::read(vault_path.join("meta/kek-canary.enc")).map_err(|e| {
        BaluardError::Io(std::io::Error::new(
            e.kind(),
            format!("reading kek canary: {e}"),
        ))
    })?;
    verify_kek_canary(&session_key, &canary).map_err(|_| {
        BaluardError::Crypto(crate::error::CryptoError::DecryptFailed(
            "master password incorrect".into(),
        ))
    })?;
    Ok(kek)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::hierarchy::RootKey;

    #[test]
    fn rk_canary_roundtrip() {
        let rk = RootKey::generate();
        let vault_id = Uuid::new_v4();
        let bytes = create_rk_canary(&rk, vault_id, 1).unwrap();
        assert!(verify_rk_canary(&rk, &bytes).is_ok());
    }

    #[test]
    fn rk_canary_wrong_key_fails() {
        let rk = RootKey::generate();
        let wrong = RootKey::generate();
        let vault_id = Uuid::new_v4();
        let bytes = create_rk_canary(&rk, vault_id, 1).unwrap();
        assert!(verify_rk_canary(&wrong, &bytes).is_err());
    }

    #[test]
    fn kek_canary_roundtrip() {
        let vault_id = Uuid::new_v4();
        let key = [42u8; 32];
        let bytes = create_kek_canary(&key, vault_id).unwrap();
        assert!(verify_kek_canary(&key, &bytes).is_ok());
    }

    #[test]
    fn kek_canary_wrong_key_fails() {
        let vault_id = Uuid::new_v4();
        let key = [42u8; 32];
        let wrong = [99u8; 32];
        let bytes = create_kek_canary(&key, vault_id).unwrap();
        assert!(verify_kek_canary(&wrong, &bytes).is_err());
    }

    #[test]
    fn master_password_verify_accepts_only_the_correct_password() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let kdf_params = crate::crypto::kdf::create_params(crate::types::KdfProfile::DesktopStd);
        std::fs::write(
            meta.join("kdf-params.json"),
            serde_json::to_string(&kdf_params).unwrap(),
        )
        .unwrap();
        let kek = crate::crypto::kdf::derive_kek("correct horse", &kdf_params).unwrap();
        let session_key = crate::crypto::hkdf_derive::derive_session_key(&kek).unwrap();
        let canary = create_kek_canary(&session_key, Uuid::new_v4()).unwrap();
        std::fs::write(meta.join("kek-canary.enc"), canary).unwrap();

        assert!(verify_master_password_at(dir.path(), "correct horse").is_ok());
        let err = verify_master_password_at(dir.path(), "wrong password").unwrap_err();
        assert!(err.to_string().contains("master password incorrect"));
    }

    #[test]
    fn member_device_verify_uses_member_canary_not_founder_canary() {
        let dir = tempfile::tempdir().unwrap();
        let meta = dir.path().join("meta");
        std::fs::create_dir(&meta).unwrap();
        let device_id = Uuid::new_v4();
        let keywrap_dir = meta.join("keywrap");
        std::fs::create_dir(&keywrap_dir).unwrap();
        std::fs::write(keywrap_dir.join(format!("{device_id}.json")), b"{}").unwrap();

        let vault_id = Uuid::new_v4();
        let kdf_params = crate::crypto::kdf::create_params(crate::types::KdfProfile::DesktopStd);
        std::fs::write(
            meta.join("kdf-params.json"),
            serde_json::to_string(&kdf_params).unwrap(),
        )
        .unwrap();
        let founder_kek = crate::crypto::kdf::derive_kek("founder-pass", &kdf_params).unwrap();
        let founder_sk = crate::crypto::hkdf_derive::derive_session_key(&founder_kek).unwrap();
        let founder_canary = create_kek_canary(&founder_sk, vault_id).unwrap();
        std::fs::write(meta.join("kek-canary.enc"), founder_canary).unwrap();

        let member_kek = crate::crypto::kdf::derive_kek("member-pass", &kdf_params).unwrap();
        let member_sk = crate::crypto::hkdf_derive::derive_session_key(&member_kek).unwrap();
        let member_canary = create_kek_canary(&member_sk, vault_id).unwrap();
        let member_unlock = serde_json::json!({
            "device_id": device_id,
            "kdf_params": kdf_params,
            "kek_canary": hex::encode(member_canary),
        });
        std::fs::write(
            meta.join("member-unlock.json"),
            serde_json::to_string(&member_unlock).unwrap(),
        )
        .unwrap();

        assert!(
            verify_master_password_at(dir.path(), "member-pass").is_ok(),
            "member password must succeed on member device"
        );
        assert!(
            verify_master_password_at(dir.path(), "founder-pass").is_err(),
            "founder password must be rejected on member device"
        );
    }

    #[test]
    fn h2_canaries_use_fresh_random_nonces() {
        let vault_id = Uuid::new_v4();
        let key = [42u8; 32];
        let kek1 = create_kek_canary(&key, vault_id).unwrap();
        let kek2 = create_kek_canary(&key, vault_id).unwrap();
        let e_kek1 = crate::vault::envelope::deserialize(&kek1).unwrap();
        let e_kek2 = crate::vault::envelope::deserialize(&kek2).unwrap();
        assert_ne!(e_kek1.nonce, e_kek2.nonce);
        assert!(verify_kek_canary(&key, &kek1).is_ok());
        assert!(verify_kek_canary(&key, &kek2).is_ok());

        let rk = RootKey::from_bytes([7u8; 64]);
        let rk1 = create_rk_canary(&rk, vault_id, 1).unwrap();
        let rk2 = create_rk_canary(&rk, vault_id, 1).unwrap();
        let e_rk1 = crate::vault::envelope::deserialize(&rk1).unwrap();
        let e_rk2 = crate::vault::envelope::deserialize(&rk2).unwrap();
        assert_ne!(e_rk1.nonce, e_rk2.nonce);
        assert!(verify_rk_canary(&rk, &rk1).is_ok());
        assert!(verify_rk_canary(&rk, &rk2).is_ok());
    }
}
