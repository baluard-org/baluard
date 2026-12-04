//! SSH key generation defaults: the post-quantum hybrid must be what
//! users get when they don't choose, with the classical types still
//! reachable and unknown types refused loudly.

use baluard_runtime::state::VaultState;

fn gen_payload(payload: &str) -> Result<serde_json::Value, String> {
    let v: serde_json::Value =
        serde_json::from_str(payload).map_err(|e| format!("Invalid JSON: {e}"))?;
    let key_type = v["type"].as_str().unwrap_or_default();
    let comment = v["comment"].as_str().unwrap_or_default();
    let out = VaultState::ssh_keygen_material(key_type, comment)?;
    serde_json::from_str(&out).map_err(|e| format!("JSON: {e}"))
}

#[test]
fn ssh_keygen_defaults_to_the_pq_hybrid_key() {
    // Empty payload = the CLI sent no --key-type, which must yield
    // OpenSSH's hybrid mldsa44-ed25519.
    let v = gen_payload("{}").expect("hybrid generation");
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
fn ssh_keygen_refuses_unknown_types_and_advertises_the_default() {
    let err = VaultState::ssh_keygen_material("rsa", "").unwrap_err();
    assert!(err.contains("Unknown SSH key type"), "got: {err}");
    assert!(
        err.contains("mldsa44-ed25519"),
        "must advertise default: {err}"
    );
}
