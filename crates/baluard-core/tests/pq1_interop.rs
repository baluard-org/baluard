//! ADR 0117 Wave PQ-1 interoperability & security-gate integration tests.
//!
//! Covers the three ADR 0117 gates:
//! - Gate 1: A pinned v3 classic vault opens cleanly on v4 and keeps v3
//!   envelope writes while any enrolled classic device remains.
//! - Gate 2: A v4 vault and hybrid wraps fail closed on older clients or when
//!   hybrid material / unknown suites are encountered (never falling back from
//!   `Some(Hybrid)` to classic).
//! - Gate 3: Mixed-fleet sync over a shared git remote handles classic +
//!   hybrid devices, enforces monotonic `PqRatchetState` against downgrade,
//!   and cuts over cleanly to v4 + minimum client floor on `rotate_pq_epoch`.

use baluard_core::crypto::{aead, hkdf_derive, hpke_wrap, kdf};
use baluard_core::error::{BaluardError, VaultError};
use baluard_core::types::{CipherInput, CipherKind, KdfProfile, LoginData, LoginUri};
use baluard_core::vault::creation::VaultCreator;
use baluard_core::vault::device_privkey;
use baluard_core::vault::handle::{CipherRead, VaultHandle};
use baluard_core::vault::keywrap;
use baluard_core::vault::min_version::{self, MIN_CLIENT_VERSION_FILE, PQ_V4_MIN_CLIENT_VERSION};
use baluard_core::vault::pq_ratchet::PQ_RATCHET_FILE;
use uuid::Uuid;

const MASTER_PW: &str = "pq1-interop-master-password";

fn login_cipher(name: &str, username: &str, password: &str) -> CipherInput {
    CipherInput {
        name: name.to_string(),
        folder_id: None,
        collection_id: None,
        kind: CipherKind::Login(LoginData {
            username: Some(username.to_string()),
            password: Some(password.to_string()),
            uris: vec![LoginUri::new("https://example.org".to_string())],
            totp_uri: None,
            autofill_on_page_load: false,
            password_revision_date: None,
            fido2_credentials: None,
            favicon: None,
        }),
        favorite: false,
        notes: None,
        custom_fields: vec![],
        created_at: None,
        password_history: vec![],
        attachments: vec![],
        archived: false,
        reprompt: false,
        tags: vec![],
    }
}

fn copy_dir_all(src: &std::path::Path, dst: &std::path::Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let target = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_all(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn cipher_name(read: CipherRead) -> String {
    match read {
        CipherRead::Decrypted(c) => c.name.clone(),
        CipherRead::Locked(l) => panic!("expected decrypted cipher, got locked: {:?}", l.id),
    }
}

/// Rewrite an existing v4 vault created by `VaultCreator` into a pinned v3
/// classic-only layout (no `min-client-version.json`, no `pq-ratchet.json`,
/// classic X25519 keywrap, and classic-only `device-privkey.json`), plus an
/// optional second classic device so tests can exercise both solo-v3 and
/// mixed-fleet behavior.
fn convert_to_pinned_v3_vault(
    vault_path: &std::path::Path,
    password: &str,
    add_second_classic_device: bool,
) -> (
    Uuid,
    Option<(Uuid, x25519_dalek::StaticSecret, ed25519_dalek::SigningKey)>,
) {
    let mut handle = VaultHandle::open(vault_path).unwrap();
    handle.unlock(password).unwrap();

    let kdf_raw = std::fs::read_to_string(vault_path.join("meta/kdf-params.json")).unwrap();
    let kdf_params = kdf::parse_kdf_params(&kdf_raw).unwrap();
    let kek = kdf::derive_kek(password, &kdf_params).unwrap();
    let seal = hkdf_derive::derive_devkey_seal_key(&kek).unwrap();

    // Unseal dev1 privkeys and re-seal classic-only (no hybrid_private).
    let dev1_id = handle.device_id;
    let dev1_raw = device_privkey::read_privkey_file(
        &vault_path.join("meta/device-privkey.json"),
        Some(&seal),
    )
    .unwrap();
    let mut dev1_json: serde_json::Value = serde_json::from_str(&dev1_raw).unwrap();
    dev1_json.as_object_mut().unwrap().remove("hybrid_private");
    let dev1_x_bytes = hex::decode(dev1_json["x25519_private"].as_str().unwrap()).unwrap();
    let dev1_x =
        x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(dev1_x_bytes.as_slice()).unwrap());
    let dev1_x_pub = x25519_dalek::PublicKey::from(&dev1_x);
    device_privkey::seal_file(
        &vault_path.join("meta/device-privkey.json"),
        &dev1_json.to_string(),
        &seal,
        Some(dev1_id),
    )
    .unwrap();

    // Rewrite dev1 keywrap to classic X25519.
    let root_bytes = handle.unlocked().root().unwrap().as_bytes().to_vec();
    let (eph, ct, tag) = hpke_wrap::wrap_key(&root_bytes, &dev1_x_pub, "root-key-keywrap").unwrap();
    let classic_kw = serde_json::json!({
        "device_id": dev1_id.to_string(),
        "ephemeral_public": hex::encode(eph),
        "encrypted_key": hex::encode(ct),
        "tag": hex::encode(tag),
    });
    std::fs::write(
        vault_path.join(format!("meta/keywrap/{dev1_id}.json")),
        serde_json::to_string_pretty(&classic_kw).unwrap(),
    )
    .unwrap();

    drop(handle);

    // Remove v4 markers and strip hybrid pubkey from dev1 roster entry.
    let _ = std::fs::remove_file(vault_path.join(MIN_CLIENT_VERSION_FILE));
    let _ = std::fs::remove_file(vault_path.join(PQ_RATCHET_FILE));

    let reg_path = vault_path.join("meta/devices.json");
    let mut reg: baluard_core::devices::DeviceRegistry =
        serde_json::from_str(&std::fs::read_to_string(&reg_path).unwrap()).unwrap();
    if let Some(entry) = reg.devices.get_mut(&dev1_id) {
        entry.hybrid_encryption_public_key = None;
    }

    let dev2_tuple = if add_second_classic_device {
        let dev2_id = Uuid::new_v4();
        let (dev2_x, dev2_x_pub) = hpke_wrap::generate_x25519_keypair();
        let (dev2_ed, dev2_vk) = baluard_core::crypto::signature::generate_ed25519_keypair();
        reg.enroll_with_id(
            dev2_id,
            "Classic v3 Laptop".into(),
            dev2_x_pub.to_bytes(),
            baluard_core::crypto::signature::verifying_key_bytes(&dev2_vk),
            Some(dev1_id),
        )
        .unwrap();
        let (eph2, ct2, tag2) =
            hpke_wrap::wrap_key(&root_bytes, &dev2_x_pub, "root-key-keywrap").unwrap();
        let kw2 = serde_json::json!({
            "device_id": dev2_id.to_string(),
            "ephemeral_public": hex::encode(eph2),
            "encrypted_key": hex::encode(ct2),
            "tag": hex::encode(tag2),
        });
        std::fs::write(
            vault_path.join(format!("meta/keywrap/{dev2_id}.json")),
            serde_json::to_string_pretty(&kw2).unwrap(),
        )
        .unwrap();
        Some((dev2_id, dev2_x, dev2_ed))
    } else {
        None
    };

    std::fs::write(&reg_path, serde_json::to_string_pretty(&reg).unwrap()).unwrap();
    (dev1_id, dev2_tuple)
}

#[test]
fn gate1_pinned_v3_vault_opens_on_v4_and_preserves_mixed_fleet_compatibility() {
    let dir = tempfile::tempdir().unwrap();
    VaultCreator::new(dir.path(), MASTER_PW, "Gate1 Primary")
        .kdf_profile(KdfProfile::MobileLow)
        .execute()
        .unwrap();

    let (_, dev2) = convert_to_pinned_v3_vault(dir.path(), MASTER_PW, true);
    let (dev2_id, dev2_x, _) = dev2.unwrap();

    // Open & unlock on v4: dev1 upgrades itself lazily while dev2 remains
    // classic-only -> writes MUST stay at envelope version 3 and NO
    // min-client-version.json floor is stamped yet.
    let mut handle = VaultHandle::open(dir.path()).unwrap();
    handle.unlock(MASTER_PW).unwrap();

    assert_eq!(
        handle.write_envelope_version(),
        baluard_core::BALUARD_VERSION_LEGACY_V3,
        "mixed classic+hybrid fleet must write v3 envelopes for classic peers"
    );
    assert!(
        !dir.path().join(MIN_CLIENT_VERSION_FILE).exists(),
        "v4 min-client-version floor must NOT be stamped while classic device remains"
    );
    let status = handle.keys().pq_fleet_status().unwrap();
    assert!(!status.all_hybrid);
    assert_eq!(status.classic_device_ids, vec![dev2_id]);
    assert!(status.hybrid_device_ids.contains(&handle.device_id));

    // New cipher written in mixed fleet uses v3 envelope version.
    let cid = handle
        .ciphers_mut()
        .add_cipher(&login_cipher(
            "Mixed Fleet Entry",
            "alice@example.org",
            "pw1",
        ))
        .unwrap();
    let cipher_bytes = std::fs::read(dir.path().join(format!("ciphers/{cid}.enc"))).unwrap();
    assert_eq!(
        cipher_bytes[0],
        baluard_core::BALUARD_VERSION_LEGACY_V3,
        "mixed-fleet cipher must carry v3 header byte"
    );
    assert_eq!(
        cipher_name(handle.ciphers().get_cipher(cid).unwrap()),
        "Mixed Fleet Entry"
    );

    // Classic peer (dev2) still holds classic keywrap and can unwrap root key.
    let kw2_raw =
        std::fs::read_to_string(dir.path().join(format!("meta/keywrap/{dev2_id}.json"))).unwrap();
    let parsed2 = keywrap::parse_keywrap_json(&kw2_raw).unwrap();
    assert!(
        parsed2.suite.is_none(),
        "dev2 keywrap remains classic while mixed"
    );
    let unwrapped = hpke_wrap::unwrap_for_recipient(
        parsed2.suite,
        &parsed2.ephemeral_public,
        &parsed2.encrypted_key,
        &parsed2.tag,
        &dev2_x,
        None,
        "root-key-keywrap",
    )
    .unwrap();
    assert_eq!(unwrapped.len(), 64);
}

#[test]
fn gate2_v4_vault_and_hybrid_wraps_fail_closed_without_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let (created_handle, _) = VaultCreator::new(dir.path(), MASTER_PW, "Gate2 Vault")
        .kdf_profile(KdfProfile::MobileLow)
        .execute()
        .unwrap();
    let dev_id = created_handle.device_id;
    drop(created_handle);

    // 1. v4 vault stamps min-client-version >= PQ_V4_MIN_CLIENT_VERSION; older
    // clients (e.g. 0.9.5 / 0.13.2) fail cleanly with VaultMinClientTooNew.
    let err = min_version::check_vault_for_version(dir.path(), "0.9.5").unwrap_err();
    match err {
        BaluardError::Vault(VaultError::VaultMinClientTooNew { required, current }) => {
            assert_eq!(required, PQ_V4_MIN_CLIENT_VERSION);
            assert_eq!(current, "0.9.5");
        }
        other => panic!("expected VaultMinClientTooNew, got {other:?}"),
    }

    // A genuinely shipped pre-PQ-0 release line must also be refused
    // (semver path with a real adjacent version, not just the sentinel).
    assert!(matches!(
        min_version::check_vault_for_version(dir.path(), "0.13.2"),
        Err(BaluardError::Vault(VaultError::VaultMinClientTooNew { .. }))
    ));

    // 2. Hybrid keywrap rejects classic-only unwrap (must NEVER silently fall
    // back to X25519 alone when suite == HybridX25519MlKem768).
    let kw_raw =
        std::fs::read_to_string(dir.path().join(format!("meta/keywrap/{dev_id}.json"))).unwrap();
    let parsed_kw = keywrap::parse_keywrap_json(&kw_raw).unwrap();
    assert_eq!(
        parsed_kw.suite,
        Some(hpke_wrap::HpkeSuite::HybridX25519MlKem768)
    );

    let kdf_raw = std::fs::read_to_string(dir.path().join("meta/kdf-params.json")).unwrap();
    let kdf_params = kdf::parse_kdf_params(&kdf_raw).unwrap();
    let kek = kdf::derive_kek(MASTER_PW, &kdf_params).unwrap();
    let seal = hkdf_derive::derive_devkey_seal_key(&kek).unwrap();
    let priv_raw = device_privkey::read_privkey_file(
        &dir.path().join("meta/device-privkey.json"),
        Some(&seal),
    )
    .unwrap();
    let priv_json: serde_json::Value = serde_json::from_str(&priv_raw).unwrap();
    let x_bytes = hex::decode(priv_json["x25519_private"].as_str().unwrap()).unwrap();
    let x_sk = x25519_dalek::StaticSecret::from(<[u8; 32]>::try_from(x_bytes.as_slice()).unwrap());

    assert!(
        hpke_wrap::unwrap_for_recipient(
            parsed_kw.suite,
            &parsed_kw.ephemeral_public,
            &parsed_kw.encrypted_key,
            &parsed_kw.tag,
            &x_sk,
            None,
            "root-key-keywrap",
        )
        .is_err(),
        "hybrid suite wrap without hybrid secret key must fail closed"
    );

    // 3. Unknown future suite tags fail cleanly rather than falling back.
    assert!(hpke_wrap::validate_suite_json_value(Some(&serde_json::json!("MlKem1024"))).is_err());

    // 4. v4 cipher envelope uses v4 header + v4 AAD (v3 AAD cannot verify).
    let mut handle = VaultHandle::open(dir.path()).unwrap();
    handle.unlock(MASTER_PW).unwrap();
    assert_eq!(
        handle.write_envelope_version(),
        baluard_core::BALUARD_VERSION
    );
    let cid = handle
        .ciphers_mut()
        .add_cipher(&login_cipher("PQ Cipher", "bob@example.org", "pw4"))
        .unwrap();
    let bytes = std::fs::read(dir.path().join(format!("ciphers/{cid}.enc"))).unwrap();
    assert_eq!(bytes[0], 4);
    let v3_aad = aead::build_aad_for_version(
        3,
        handle.vault_id,
        baluard_core::types::ObjectType::Cipher,
        cid,
        Some(baluard_core::types::Tier::Xs),
        baluard_core::ALG_AES_256_GCM,
        1,
        1,
    );
    let v4_aad = aead::build_aad(
        handle.vault_id,
        baluard_core::types::ObjectType::Cipher,
        cid,
        Some(baluard_core::types::Tier::Xs),
        baluard_core::ALG_AES_256_GCM,
        1,
        1,
    );
    assert_ne!(v3_aad, v4_aad);
}

#[cfg(feature = "git-sync")]
#[test]
fn gate3_mixed_fleet_sync_ratchet_and_epoch_rotation_cutover() {
    use baluard_core::sync::commit::COMMIT_MESSAGE;
    use baluard_core::sync::engine::{PullResult, SyncEngine};

    let dev1_dir = tempfile::tempdir().unwrap();
    VaultCreator::new(dev1_dir.path(), MASTER_PW, "Primary Desktop")
        .kdf_profile(KdfProfile::MobileLow)
        .execute()
        .unwrap();

    // Establish a classic v3 two-device fleet and push initial history to bare remote.
    let (dev1_id, dev2) = convert_to_pinned_v3_vault(dev1_dir.path(), MASTER_PW, true);
    let (dev2_id, dev2_x, dev2_ed) = dev2.unwrap();

    let dev1_kdf_raw =
        std::fs::read_to_string(dev1_dir.path().join("meta/kdf-params.json")).unwrap();
    let dev1_kdf = kdf::parse_kdf_params(&dev1_kdf_raw).unwrap();
    let dev1_kek = kdf::derive_kek(MASTER_PW, &dev1_kdf).unwrap();
    let dev1_seal = hkdf_derive::derive_devkey_seal_key(&dev1_kek).unwrap();

    let eng1 = SyncEngine::new(dev1_dir.path(), &dev1_id.to_string(), Some(&dev1_seal));
    let repo1 = eng1.init_repo().unwrap();
    eng1.commit_all(&repo1, COMMIT_MESSAGE).unwrap();

    let bare = tempfile::tempdir().unwrap();
    let bare_repo = git2::Repository::init_bare(bare.path()).unwrap();
    bare_repo.set_head("refs/heads/main").unwrap();
    let remote_url = format!("file://{}", bare.path().display());
    repo1.remote("origin", &remote_url).unwrap();
    eng1.push(&repo1, "origin").unwrap();

    // Clone onto dev2 (classic v3 peer) and equip its sealed classic device-privkey.json.
    let dev2_dir = tempfile::tempdir().unwrap();
    let repo2 = git2::Repository::clone(&remote_url, dev2_dir.path()).unwrap();
    let dev2_inner = serde_json::json!({
        "device_id": dev2_id.to_string(),
        "x25519_private": hex::encode(dev2_x.to_bytes()),
        "ed25519_private": hex::encode(dev2_ed.to_bytes()),
    })
    .to_string();
    device_privkey::seal_file(
        &dev2_dir.path().join("meta/device-privkey.json"),
        &dev2_inner,
        &dev1_seal,
        Some(dev2_id),
    )
    .unwrap();
    device_privkey::write_device_id(dev2_dir.path(), dev2_id).unwrap();
    let eng2 = SyncEngine::new(dev2_dir.path(), &dev2_id.to_string(), Some(&dev1_seal));

    // Upgrade dev1 on v4: unlocks, lazily mints & publishes dev1 hybrid keys
    // while dev2 stays classic, writes v3 cipher, commits and pushes.
    let mut handle1 = VaultHandle::open(dev1_dir.path()).unwrap();
    handle1.unlock(MASTER_PW).unwrap();
    assert_eq!(
        handle1.write_envelope_version(),
        baluard_core::BALUARD_VERSION_LEGACY_V3
    );
    let c1 = handle1
        .ciphers_mut()
        .add_cipher(&login_cipher("Shared Bank", "alice", "s3cr3t"))
        .unwrap();
    eng1.commit_all(&repo1, COMMIT_MESSAGE).unwrap();
    eng1.push(&repo1, "origin").unwrap();

    // Classic dev2 pulls dev1's mixed-fleet update cleanly (no v4 floor yet).
    let pulled2 = eng2.pull(&repo2, "origin").unwrap();
    assert!(matches!(
        pulled2,
        PullResult::FastForward | PullResult::Merged
    ));
    assert!(dev2_dir.path().join(format!("ciphers/{c1}.enc")).exists());

    // Downgrade guard layer 1: even if dev2 mutates meta/devices.json on disk
    // to strip dev1's hybrid_encryption_public_key, commit_all refuses &
    // reverts the tampering rather than publishing a downgrade.
    let dev2_devices_path = dev2_dir.path().join("meta/devices.json");
    let dev2_devices_orig = std::fs::read(&dev2_devices_path).unwrap();
    {
        let mut reg: baluard_core::devices::DeviceRegistry =
            serde_json::from_slice(&dev2_devices_orig).unwrap();
        assert!(
            reg.devices
                .get(&dev1_id)
                .unwrap()
                .hybrid_encryption_public_key
                .is_some()
        );
        reg.devices
            .get_mut(&dev1_id)
            .unwrap()
            .hybrid_encryption_public_key = None;
        std::fs::write(
            &dev2_devices_path,
            serde_json::to_string_pretty(&reg).unwrap(),
        )
        .unwrap();
    }
    eng2.commit_all(&repo2, COMMIT_MESSAGE).unwrap();
    let reg_after_commit: baluard_core::devices::DeviceRegistry =
        serde_json::from_str(&std::fs::read_to_string(&dev2_devices_path).unwrap()).unwrap();
    assert!(
        reg_after_commit
            .devices
            .get(&dev1_id)
            .unwrap()
            .hybrid_encryption_public_key
            .is_some(),
        "commit_all must revert unauthorized stripping of a peer's hybrid key"
    );

    // Cutover: while classic dev2 remains, rotate_pq_epoch(false) refuses;
    // rotate_pq_epoch(true) excludes stale classic dev2, rotates root key,
    // migrates files to v4, and stamps meta/min-client-version.json.
    assert!(
        handle1.keys_mut().rotate_pq_epoch(false).is_err(),
        "rotate_pq_epoch(false) must refuse while a classic device remains"
    );
    let report = handle1.keys_mut().rotate_pq_epoch(true).unwrap();
    assert_eq!(report.excluded_device_ids, vec![dev2_id]);
    assert!(report.min_client_version_stamped);
    assert_eq!(report.vault_format_version, baluard_core::BALUARD_VERSION);

    let c1_after = std::fs::read(dev1_dir.path().join(format!("ciphers/{c1}.enc"))).unwrap();
    assert_eq!(
        c1_after[0], 4,
        "post-cutover cipher must be re-encrypted under v4 envelope"
    );
    eng1.commit_all(&repo1, COMMIT_MESSAGE).unwrap();
    eng1.push(&repo1, "origin").unwrap();

    // Clone from cutover remote and verify old client version check rejects while v4 unlocks.
    let verify_dir = tempfile::tempdir().unwrap();
    let _ = git2::Repository::clone(&remote_url, verify_dir.path()).unwrap();
    assert!(matches!(
        min_version::check_vault_for_version(verify_dir.path(), "0.9.5"),
        Err(BaluardError::Vault(VaultError::VaultMinClientTooNew { .. }))
    ));
    assert!(
        min_version::check_vault_for_version(verify_dir.path(), PQ_V4_MIN_CLIENT_VERSION).is_ok()
    );

    // The floor sticks locally: once the v4 requirement was accepted,
    // deleting the marker must not lower the bar for an older client
    // (review F4 anti-rollback).
    let marker_path = verify_dir.path().join(MIN_CLIENT_VERSION_FILE);
    assert!(marker_path.exists());
    std::fs::remove_file(&marker_path).unwrap();
    assert!(matches!(
        min_version::check_vault_for_version(verify_dir.path(), "0.13.2"),
        Err(BaluardError::Vault(VaultError::VaultMinClientTooNew { .. }))
    ));

    drop(handle1);
    let mut reopened = VaultHandle::open(dev1_dir.path()).unwrap();
    reopened.unlock(MASTER_PW).unwrap();
    assert_eq!(
        cipher_name(reopened.ciphers().get_cipher(c1).unwrap()),
        "Shared Bank"
    );
}

/// Gate 1 against REAL pre-PQ bytes: the committed v096 interop fixture
/// (created by a pre-PQ-0 release binary) must open and decrypt on the v4
/// code line, pinning back-compat against actual history rather than a
/// rewritten fixture (review F2).
#[test]
fn gate1_real_v096_fixture_opens_on_v4() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../baluard-cli/tests/fixtures/v096-vault/vaults/baluard-fixture");
    assert!(src.exists(), "fixture missing: {}", src.display());
    let dir = tempfile::tempdir().unwrap();
    let dst = dir.path().join("vault");
    copy_dir_all(&src, &dst);

    let mut handle = VaultHandle::open(&dst).unwrap();
    handle.unlock("interop-fixture-0.9.6").unwrap();
    let ids = handle.ciphers().list_cipher_ids().unwrap();
    let names: Vec<String> = ids
        .into_iter()
        .map(|id| cipher_name(handle.ciphers().get_cipher(id).unwrap()))
        .collect();
    assert!(
        names.iter().any(|n| n.contains("InterOp Site")),
        "fixture ciphers: {names:?}"
    );
}

// ── Gate 4: PQ-2 dual signatures ─────────────────────────────────────

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn own_device_id(dir: &std::path::Path, seal: &[u8; 32]) -> Uuid {
    let (inner, _) = device_privkey::read_privkey_file_with_ck(
        &dir.join("meta/device-privkey.json"),
        Some(seal),
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&inner).unwrap();
    Uuid::parse_str(v["device_id"].as_str().unwrap()).unwrap()
}

fn devkey_seal_for(dir: &std::path::Path, pw: &str) -> zeroize::Zeroizing<[u8; 32]> {
    use baluard_core::crypto::{hkdf_derive, kdf};
    let raw = std::fs::read_to_string(dir.join("meta/kdf-params.json")).unwrap();
    let kek = kdf::derive_kek(pw, &kdf::parse_kdf_params(&raw).unwrap()).unwrap();
    hkdf_derive::derive_devkey_seal_key(&kek).unwrap()
}

/// Gate 4 (ADR 0117 PQ-2): a device that published an ML-DSA signing key
/// dual-signs its commits; verification enforces the AND policy, accepts
/// the publish commit Ed25519-only, refuses a stripped-downgrade commit
/// once the floor is sticky, and the whole chain stays verifiable by the
/// unchanged Ed25519 path.
#[test]
fn gate4_dual_signature_publish_downgrade_and_floor() {
    use baluard_core::devices::DeviceRegistry;
    use baluard_core::sync::commit::COMMIT_MESSAGE;
    use baluard_core::sync::engine::SyncEngine;
    use baluard_core::vault::pq_ratchet::PqRatchetState;

    let dir = tempfile::tempdir().unwrap();
    let (mut handle, _) = VaultCreator::new(dir.path(), MASTER_PW, "PQ2 Device")
        .kdf_profile(KdfProfile::MobileLow)
        .execute()
        .unwrap();
    let seal = devkey_seal_for(dir.path(), MASTER_PW);

    // 1. First unlock mints both PQ secrets (storage only, nothing published).
    handle.unlock(MASTER_PW).unwrap();
    {
        let (inner, _) = device_privkey::read_privkey_file_with_ck(
            &dir.path().join("meta/device-privkey.json"),
            Some(&seal),
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&inner).unwrap();
        assert!(
            v["mldsa65_private"].as_str().is_some(),
            "first unlock must store the ML-DSA seed"
        );
    }

    // 2. Enter PQ signing mode (the admin cutover equivalent).
    let mut ratchet = PqRatchetState::load_or_default(dir.path()).unwrap();
    assert!(ratchet.observe_pq_signing(now_secs()));
    ratchet.save(dir.path()).unwrap();

    // 3. Second unlock publishes the ML-DSA verifying key into the roster.
    handle.lock();
    handle.unlock(MASTER_PW).unwrap();
    let dev_id = own_device_id(dir.path(), &seal);
    let reg: DeviceRegistry = serde_json::from_str(
        &std::fs::read_to_string(dir.path().join("meta/devices.json")).unwrap(),
    )
    .unwrap();
    let entry = reg.devices.get(&dev_id).expect("self roster entry");
    assert!(
        entry.hybrid_signing_public_key.is_some(),
        "signing mode unlock must publish the ML-DSA key"
    );

    // 4. Sync history: the publish commit (parent roster lacks the key) is
    //    Ed25519-only; the next commit is dual-signed.
    let eng = SyncEngine::new(dir.path(), &dev_id.to_string(), Some(&seal));
    let repo = eng.init_repo().unwrap();
    eng.commit_all(&repo, COMMIT_MESSAGE).unwrap();
    let _ = handle
        .ciphers_mut()
        .add_cipher(&login_cipher("PQ2 Site", "alice", "pq-pass"))
        .unwrap();
    eng.commit_all(&repo, COMMIT_MESSAGE).unwrap();
    let dual_oid = repo.head().unwrap().peel_to_commit().unwrap().id();
    eng.verify_commit_signatures(&repo, &[dual_oid])
        .expect("dual-signed commit must verify under the AND policy");

    // 5. Downgrade forge: same tree and signer, but no PQ header. The
    //    sticky floor from the dual commit refuses it.
    let dual = repo.find_commit(dual_oid).unwrap();
    let parents: Vec<git2::Commit<'_>> = dual.parents().collect();
    let parent_refs: Vec<&git2::Commit<'_>> = parents.iter().collect();
    let buf = repo
        .commit_create_buffer(
            &dual.author(),
            &dual.committer(),
            COMMIT_MESSAGE,
            &dual.tree().unwrap(),
            &parent_refs,
        )
        .unwrap();
    let raw = buf.as_str().unwrap();
    let (inner, _) = device_privkey::read_privkey_file_with_ck(
        &dir.path().join("meta/device-privkey.json"),
        Some(&seal),
    )
    .unwrap();
    let v: serde_json::Value = serde_json::from_str(&inner).unwrap();
    use zeroize::Zeroize;
    let mut ed_bytes = hex::decode(v["ed25519_private"].as_str().unwrap()).unwrap();
    let ed =
        ed25519_dalek::SigningKey::from_bytes(<&[u8; 32]>::try_from(ed_bytes.as_slice()).unwrap());
    ed_bytes.zeroize();
    let sig = baluard_core::crypto::signature::sign(&ed, raw.as_bytes()).unwrap();
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(sig.to_bytes());
    let sig_field =
        format!("-----BEGIN BALUARD SIGNATURE-----\n{b64}\n-----END BALUARD SIGNATURE-----");
    let forged_oid = repo.commit_signed(raw, &sig_field, None).unwrap();
    repo.reference("refs/heads/forge", forged_oid, true, "downgrade attempt")
        .unwrap();
    let err = eng
        .verify_commit_signatures(&repo, &[forged_oid])
        .expect_err("Ed25519-only commit from a PQ-keyed device must be refused");
    assert!(
        err.to_string()
            .to_lowercase()
            .contains("dual ml-dsa signature"),
        "expected the PQ-required wording, got: {err}"
    );
    repo.find_reference("refs/heads/forge")
        .unwrap()
        .delete()
        .unwrap();

    // 6. The unchanged Ed25519-only verification path still validates the
    //    whole honest history (old-binary compatibility shape).
    let publish_oid = dual.parent_id(0).unwrap();
    eng.verify_commit_signatures(&repo, &[publish_oid])
        .expect("Ed25519-only publish commit must stay verifiable");
}
