//! Generation of OpenSSH hybrid post-quantum `ssh-mldsa44-ed25519`
//! keypairs (draft-miller-sshm-mldsa44-ed25519-composite-sigs, the
//! signature algorithm OpenSSH 10.6 enables by default). The RustCrypto
//! ssh-key crate carries no ML-DSA support, so the openssh-key-v1
//! container is encoded here directly; the daemon agent's decoder is
//! the wire contract and cross-checks this encoder in its test suite.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use sha2::Digest as _;
use zeroize::{Zeroize, Zeroizing};

/// The CLI-facing name of the default generated key type.
pub const SSH_HYBRID_KEY_TYPE: &str = "mldsa44-ed25519";

const ALG: &str = "ssh-mldsa44-ed25519";
const MLDSA44_VK_LEN: usize = 1312;
const ED25519_PK_LEN: usize = 32;
const HYBRID_SK_LEN: usize = 64;

pub struct SshHybridKeyMaterial {
    /// One-line OpenSSH public key (`<alg> <base64 blob> <comment>`).
    pub public_key: String,
    /// `SHA256:<unpadded base64>` of the public blob, as ssh-keygen -l prints.
    pub fingerprint: String,
    /// Unencrypted OpenSSH PEM; the vault encrypts it at rest.
    pub private_key_openssh: Zeroizing<String>,
}

fn put_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

pub fn generate_keypair(comment: &str) -> SshHybridKeyMaterial {
    // The comment lands verbatim in the one-line public key and the PEM;
    // control bytes would split those lines.
    let comment: String = comment
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let mut mldsa_seed = Zeroizing::new([0u8; 32]);
    let mut ed_seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *mldsa_seed).expect("os entropy");
    getrandom::fill(&mut *ed_seed).expect("os entropy");

    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(*mldsa_seed).into());
    let vk = ml_dsa::Keypair::verifying_key(&sk);
    let mut pk = Vec::with_capacity(MLDSA44_VK_LEN + ED25519_PK_LEN);
    pk.extend_from_slice(vk.encode().as_slice());
    pk.extend_from_slice(
        &ed25519_dalek::SigningKey::from_bytes(&ed_seed)
            .verifying_key()
            .to_bytes(),
    );

    let mut pub_blob = Vec::new();
    put_string(&mut pub_blob, ALG.as_bytes());
    put_string(&mut pub_blob, &pk);

    // OpenSSH's container carries two equal random check ints.
    let mut check = [0u8; 4];
    getrandom::fill(&mut check).expect("os entropy");
    let mut priv_section = Vec::new();
    priv_section.extend_from_slice(&check);
    priv_section.extend_from_slice(&check);
    put_string(&mut priv_section, ALG.as_bytes());
    // serialize_private repeats the public key before the sk
    // (ssh-mldsa-eddsa.c); OpenSSH's parser refuses the container
    // without it.
    put_string(&mut priv_section, &pk);
    let mut sk_field = Zeroizing::new(Vec::with_capacity(HYBRID_SK_LEN));
    sk_field.extend_from_slice(&*mldsa_seed);
    sk_field.extend_from_slice(&*ed_seed);
    put_string(&mut priv_section, &sk_field);
    put_string(&mut priv_section, comment.as_bytes());
    // Padding fills to the 8-byte cipher block with 1..n, and is empty
    // when already aligned.
    let pad_len = (8 - (priv_section.len() % 8)) % 8;
    priv_section.extend(1..=pad_len as u8);

    let mut raw = Vec::new();
    raw.extend_from_slice(b"openssh-key-v1\0");
    put_string(&mut raw, b"none");
    put_string(&mut raw, b"none");
    put_string(&mut raw, b"");
    raw.extend_from_slice(&1u32.to_be_bytes());
    put_string(&mut raw, &pub_blob);
    put_string(&mut raw, &priv_section);

    let b64 = Zeroizing::new(BASE64_STANDARD.encode(&raw));
    let mut pem = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(70) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");

    let fingerprint = format!(
        "SHA256:{}",
        BASE64_STANDARD_NO_PAD.encode(sha2::Sha256::digest(&pub_blob))
    );
    let public_key = format!("{ALG} {} {comment}", BASE64_STANDARD.encode(&pub_blob))
        .trim_end()
        .to_string();

    raw.zeroize();
    priv_section.zeroize();

    SshHybridKeyMaterial {
        public_key,
        fingerprint,
        private_key_openssh: Zeroizing::new(pem),
    }
}
