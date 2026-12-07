//! SSH key generation defaults: the post-quantum hybrid must be what
//! users get when they don't choose, with the classical types still
//! reachable and unknown types refused loudly.

fn gen_payload(payload: &str) -> Result<serde_json::Value, String> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
    let key_type = v["type"].as_str().unwrap_or_default();
    let comment = v["comment"].as_str().unwrap_or_default();
    let out = baluard_runtime::domains::DevicesHandle::ssh_keygen_material(key_type, comment)?;
    serde_json::from_str(&out).map_err(|e| format!("JSON: {e}"))
}

#[test]
fn ssh_keygen_pins_the_pq_hybrid_as_the_explicit_default() {
    // The CLI's own default flag value must yield OpenSSH's hybrid
    // mldsa44-ed25519.
    let v = gen_payload(r#"{"type":"mldsa44-ed25519"}"#).expect("hybrid generation");
    let public = v["public_key"].as_str().unwrap();
    assert!(
        public.starts_with("ssh-mldsa44-ed25519 "),
        "default must be the hybrid, got: {public}"
    );
    assert!(v["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    let private = v["private_key"].as_str().unwrap();
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(private.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));

    let explicit =
        gen_payload(r#"{"type":"mldsa44-ed25519","comment":"gen@test"}"#).expect("explicit");
    assert!(
        explicit["public_key"]
            .as_str()
            .unwrap()
            .contains("gen@test")
    );
}

#[test]
fn ssh_keygen_keeps_the_classical_types_reachable() {
    let ed = gen_payload(r#"{"type":"ed25519"}"#).expect("ed25519");
    assert!(
        ed["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ssh-ed25519 ")
    );
    let ecdsa = gen_payload(r#"{"type":"ecdsa256"}"#).expect("ecdsa256");
    assert!(
        ecdsa["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp256 ")
    );
}

#[test]
fn ssh_keygen_matches_the_reference_sdk_algorithm_set() {
    // The classical set must cover every mainstream algorithm other
    // managers generate - Ed25519, Rsa3072/Rsa4096, and EcdsaP256/384/521
    // - alongside the PQ hybrid default.
    let rsa3072 = gen_payload(r#"{"type":"rsa3072"}"#).expect("rsa3072");
    assert!(
        rsa3072["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ssh-rsa ")
    );
    let p384 = gen_payload(r#"{"type":"ecdsa384"}"#).expect("ecdsa384");
    assert!(
        p384["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp384 ")
    );
    let p521 = gen_payload(r#"{"type":"ecdsa521"}"#).expect("ecdsa521");
    assert!(
        p521["public_key"]
            .as_str()
            .unwrap()
            .starts_with("ecdsa-sha2-nistp521 ")
    );
}

#[test]
fn ssh_keygen_restores_rsa4096_for_legacy_hosts() {
    // Legacy hosts reject PQ and sometimes even modern EC keys; RSA 4096
    // generation must be reachable again (L7 removal reverted per user
    // order - Marvin affects RSA decryption oracles, not local
    // generation/signing).
    let rsa = gen_payload(r#"{"type":"rsa"}"#).expect("rsa generation");
    let public = rsa["public_key"].as_str().unwrap();
    assert!(public.starts_with("ssh-rsa "), "got: {public}");
    assert!(rsa["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    let private = rsa["private_key"].as_str().unwrap();
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    assert!(private.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
}

#[test]
fn ssh_keygen_refuses_unknown_types_and_advertises_the_default() {
    let err = baluard_runtime::domains::DevicesHandle::ssh_keygen_material("dsa", "").unwrap_err();
    assert!(err.contains("Unknown SSH key type"), "got: {err}");
    assert!(
        err.contains("mldsa44-ed25519"),
        "must advertise default: {err}"
    );
}

#[test]
fn ssh_keygen_strips_control_bytes_from_the_comment() {
    // The comment rides the one-line public key and the PEM header; a
    // newline in it would split both.
    let v =
        gen_payload(r#"{"type":"mldsa44-ed25519","comment":"bad\nline\tok"}"#).expect("generation");
    let public = v["public_key"].as_str().unwrap();
    assert_eq!(public.lines().count(), 1, "got: {public}");
    assert!(public.contains("badlineok"), "got: {public}");
    let private = v["private_key"].as_str().unwrap();
    let body = private
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>();
    assert!(body.iter().all(|l| !l.is_empty()), "pem line split");
}

#[test]
fn ssh_keygen_refuses_a_missing_type_instead_of_picking_one() {
    // A caller that forgets the type field must get an error, not a
    // silently-chosen algorithm.
    let err = baluard_runtime::domains::DevicesHandle::ssh_keygen_material("", "").unwrap_err();
    assert!(err.contains("Missing SSH key type"), "got: {err}");
    let err =
        baluard_runtime::domains::DevicesHandle::ssh_keygen_material("ed448", "").unwrap_err();
    assert!(err.contains("Unknown SSH key type"), "got: {err}");
}
