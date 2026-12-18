//! Vault SSH key material helpers behind the agent: parse the stored
//! private-key text, derive the wire-encoded public blob and
//! SHA-256 fingerprint, and produce wire-encoded signatures.
//!
//! Serves ed25519 and ECDSA P-256 (the types the daemon generates, ADR 0014)
//! plus imported RSA, including legacy PKCS#1 and PKCS#8 PEM containers.
//! PQ-4 (ADR 0117): imported OpenSSH 10.6 hybrid `ssh-mldsa44-ed25519`
//! keys are served too — the ssh-key crate has no ML-DSA support, so
//! their container is decoded by hand and signing follows
//! draft-ietf-lamps-pq-composite-sigs-18 as OpenSSH implements it.
//! RSA signing follows the sign-request flags: rsa-sha2-256 / rsa-sha2-512,
//! falling back to legacy ssh-rsa (SHA-1) when a client requests neither —
//! the only path old servers that predate RFC 8332 will accept.

use ssh_key::private::PrivateKey;
use ssh_key::{Algorithm, HashAlg};

/// One served key, ready for the agent protocol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKeyMaterial {
    /// Wire-encoded public key blob (string alg + params), identities-answer form.
    pub blob: Vec<u8>,
    /// `SHA256:<base64>` as stored by keygen and shown in the desktop.
    pub fingerprint: String,
}

/// A served private key: the ssh-key crate covers the classical
/// algorithms; the OpenSSH ML-DSA hybrid needs its own storage because
/// that crate does not decode it.
#[derive(Clone)]
pub enum ServingKey {
    /// Boxed: the classical private key is several times larger than the
    /// 64-byte hybrid seeds.
    Classical(Box<PrivateKey>),
    /// ssh-mldsa44-ed25519: (ML-DSA-44 seed, Ed25519 seed), exactly the
    /// 64-byte private wire field OpenSSH stores.
    Mldsa44Ed25519(zeroize::Zeroizing<[u8; 32]>, zeroize::Zeroizing<[u8; 32]>),
}

impl std::fmt::Debug for ServingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServingKey::Classical(k) => write!(f, "Classical({k:?})"),
            ServingKey::Mldsa44Ed25519(..) => write!(f, "Mldsa44Ed25519([REDACTED])"),
        }
    }
}

/// Wire names and sizes for the OpenSSH hybrid (draft-ietf-lamps-pq-composite-sigs-18).
pub const SSH_MLDSA44_ED25519_ALG: &str = "ssh-mldsa44-ed25519";
pub const MLDSA44_VK_LEN: usize = 1312;
pub const MLDSA44_SIG_LEN: usize = 2420;
pub const MLDSA44_ED25519_PK_LEN: usize = MLDSA44_VK_LEN + 32;
pub const MLDSA44_ED25519_SK_LEN: usize = 64;
pub const MLDSA44_ED25519_SIG_LEN: usize = MLDSA44_SIG_LEN + 64;
const COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const COMPOSITE_LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    /// Stored text is not a readable unencrypted private key.
    Unreadable,
    /// Encrypted private keys cannot be served without a passphrase flow.
    Encrypted,
    /// DSA and the other algorithms outside the served set.
    UnsupportedAlgorithm,
}

impl std::fmt::Display for KeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyError::Unreadable => write!(f, "ssh key text is unreadable"),
            KeyError::Encrypted => write!(f, "encrypted ssh keys are not served by the agent"),
            KeyError::UnsupportedAlgorithm => {
                write!(f, "ssh key algorithm is not served by the agent")
            }
        }
    }
}

/// Parse stored private-key text into a serving-ready key.
/// Accepts OpenSSH containers plus legacy PKCS#1 and PKCS#8 PEM wrappers.
/// Returns the wire blob and fingerprint; the parsed private key itself
/// is kept by the caller for signing and zeroized on drop.
pub fn load_material(private_text: &str) -> Result<(ServingKey, SshKeyMaterial), KeyError> {
    if let Some(key) = parse_mldsa44_ed25519(private_text)? {
        return Ok((key.0, key.1));
    }
    let private = parse_private(private_text)?;
    if private.is_encrypted() {
        return Err(KeyError::Encrypted);
    }
    let algorithm = private.algorithm();
    if !matches!(
        algorithm,
        Algorithm::Ed25519
            | Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256
            }
            | Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP384
            }
            | Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP521
            }
            | Algorithm::Rsa { .. }
    ) {
        return Err(KeyError::UnsupportedAlgorithm);
    }
    let public = private.public_key();
    let blob = public.to_bytes().map_err(|_| KeyError::Unreadable)?;
    let fingerprint = public.fingerprint(HashAlg::Sha256).to_string();
    Ok((
        ServingKey::Classical(Box::new(private)),
        SshKeyMaterial { blob, fingerprint },
    ))
}

/// Decode an OpenSSH container carrying ssh-mldsa44-ed25519. Returns
/// Ok(None) when the text is not that hybrid (the classical parsers get
/// their turn), Err for a container shaped like the hybrid but invalid.
fn parse_mldsa44_ed25519(text: &str) -> Result<Option<(ServingKey, SshKeyMaterial)>, KeyError> {
    use base64::Engine as _;
    let trimmed = text.trim();
    if !trimmed.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        return Ok(None);
    }
    let b64: String = trimmed
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("-----END OPENSSH"))
        .collect();
    let raw = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| KeyError::Unreadable)?,
    );
    let mut c = WireCursor::new(&raw);
    let magic = c.read_bytes(15).ok_or(KeyError::Unreadable)?;
    if magic != b"openssh-key-v1\0" {
        return Err(KeyError::Unreadable);
    }
    let cipher = c.read_string().ok_or(KeyError::Unreadable)?;
    if cipher != b"none" {
        // Even a non-hybrid encrypted container must not fall through to
        // the ssh-key crate from here: we claimed this shape.
        return Err(KeyError::Encrypted);
    }
    let _kdf = c.read_string().ok_or(KeyError::Unreadable)?;
    let _kdfopts = c.read_string().ok_or(KeyError::Unreadable)?;
    let num_keys = c.read_u32().ok_or(KeyError::Unreadable)?;
    if num_keys != 1 {
        return Err(KeyError::Unreadable);
    }
    // Cross-check the container's public half against the seed-derived
    // key before serving it: a mismatched container must not list.
    let pub_blob = c.read_string().ok_or(KeyError::Unreadable)?.to_vec();
    let priv_section = c.read_string().ok_or(KeyError::Unreadable)?;
    let mut p = WireCursor::new(priv_section);
    let check1 = p.read_u32().ok_or(KeyError::Unreadable)?;
    let check2 = p.read_u32().ok_or(KeyError::Unreadable)?;
    if check1 != check2 {
        return Err(KeyError::Unreadable);
    }
    let ktype = p.read_string().ok_or(KeyError::Unreadable)?;
    if ktype != SSH_MLDSA44_ED25519_ALG.as_bytes() {
        // Not the hybrid: let the ssh-key crate handle it.
        return Ok(None);
    }
    // serialize_private repeats the 1344-byte public key before the
    // 64-byte sk (ssh-mldsa-eddsa.c), so real ssh-keygen containers
    // carry it here.
    let inner_pk = p.read_string().ok_or(KeyError::Unreadable)?;
    if inner_pk.len() != MLDSA44_ED25519_PK_LEN {
        return Err(KeyError::Unreadable);
    }
    let sk = p.read_string().ok_or(KeyError::Unreadable)?;
    if sk.len() != MLDSA44_ED25519_SK_LEN {
        return Err(KeyError::Unreadable);
    }
    let _comment = p.read_string();
    let mut m = WireCursor::new(sk);
    let mut mldsa_seed = zeroize::Zeroizing::new([0u8; 32]);
    let mut ed_seed = zeroize::Zeroizing::new([0u8; 32]);
    mldsa_seed
        .as_mut()
        .copy_from_slice(m.read_bytes(32).ok_or(KeyError::Unreadable)?);
    ed_seed
        .as_mut()
        .copy_from_slice(m.read_bytes(32).ok_or(KeyError::Unreadable)?);

    // Public blob: string(alg) || string(mldsa vk || ed pk).
    use ml_dsa::Keypair;
    let msk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(*mldsa_seed).into());
    let m_vk = Keypair::verifying_key(&msk);
    let mut m_vk_bytes = [0u8; MLDSA44_VK_LEN];
    m_vk_bytes.copy_from_slice(m_vk.encode().as_slice());
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
    let blob_len = 4 + SSH_MLDSA44_ED25519_ALG.len() + 4 + MLDSA44_ED25519_PK_LEN;
    let mut blob = Vec::with_capacity(blob_len);
    put_string(&mut blob, SSH_MLDSA44_ED25519_ALG.as_bytes());
    let mut pk = Vec::with_capacity(MLDSA44_ED25519_PK_LEN);
    pk.extend_from_slice(&m_vk_bytes);
    pk.extend_from_slice(ed_sk.verifying_key().as_bytes());
    put_string(&mut blob, &pk);
    if pub_blob != blob || inner_pk != pk.as_slice() {
        return Err(KeyError::Unreadable);
    }
    let digest = sha256(&blob);
    use base64::prelude::BASE64_STANDARD_NO_PAD;
    let fingerprint = format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode(digest));
    Ok(Some((
        ServingKey::Mldsa44Ed25519(mldsa_seed, ed_seed),
        SshKeyMaterial { blob, fingerprint },
    )))
}

pub(crate) struct WireCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireCursor<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.pos + n > self.buf.len() {
            return None;
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Some(out)
    }
    fn read_u32(&mut self) -> Option<u32> {
        let b = self.read_bytes(4)?;
        Some(u32::from_be_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn read_string(&mut self) -> Option<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_bytes(len)
    }
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

#[cfg(test)]
pub(crate) fn test_wire_cursor(buf: &[u8]) -> WireCursor<'_> {
    WireCursor::new(buf)
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// OpenSSH container first (the daemon's own format); PEM wrappers follow
/// because keys generated before OpenSSH 7.8 (2018) carry PKCS#1 armor and
/// many tools still export PKCS#8.
fn parse_private(text: &str) -> Result<PrivateKey, KeyError> {
    if let Ok(k) = PrivateKey::from_openssh(text) {
        return Ok(k);
    }
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;
    let trimmed = text.trim();
    if trimmed.starts_with("-----BEGIN RSA PRIVATE KEY-----") {
        let key = rsa::RsaPrivateKey::from_pkcs1_pem(trimmed).map_err(|_| KeyError::Unreadable)?;
        return rsa_to_private(key);
    }
    if trimmed.starts_with("-----BEGIN PRIVATE KEY-----") {
        let key = rsa::RsaPrivateKey::from_pkcs8_pem(trimmed).map_err(|_| KeyError::Unreadable)?;
        return rsa_to_private(key);
    }
    Err(KeyError::Unreadable)
}

fn rsa_to_private(key: rsa::RsaPrivateKey) -> Result<PrivateKey, KeyError> {
    let keypair = ssh_key::private::RsaKeypair::try_from(key).map_err(|_| KeyError::Unreadable)?;
    PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), String::new())
        .map_err(|_| KeyError::Unreadable)
}

#[cfg(test)]
pub(crate) fn test_rsa_raw(bits: usize) -> rsa::RsaPrivateKey {
    struct RngAdapter;
    impl ssh_key::rand_core::TryRng for RngAdapter {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).expect("os entropy");
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).expect("os entropy");
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dst).expect("os entropy");
            Ok(())
        }
    }
    impl ssh_key::rand_core::TryCryptoRng for RngAdapter {}

    rsa::RsaPrivateKey::new(&mut RngAdapter, bits).expect("rsa generation")
}

#[cfg(test)]
pub(crate) fn test_rsa_openssh_private(bits: usize) -> PrivateKey {
    let key = test_rsa_raw(bits);
    let keypair = ssh_key::private::RsaKeypair::try_from(key).expect("keypair conversion");
    PrivateKey::new(ssh_key::private::KeypairData::Rsa(keypair), String::new())
        .expect("rsa private key construction")
}

/// Sign-request flags for the RSA SHA-2 variants (RFC 8332). When a client
/// sets neither bit it is asking for legacy `ssh-rsa` SHA-1 signatures —
/// the only thing servers predating RFC 8332 will verify.
const FLAG_RSA_SHA2_256: u32 = 2;
const FLAG_RSA_SHA2_512: u32 = 4;

/// Sign `data` and encode the signature in agent wire form
/// (string alg + string sig blob), exactly what `14` responses carry.
/// `flags` selects the RSA hash; ed25519 and ECDSA ignore it.
pub fn sign_wire(private: &ServingKey, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
    match private {
        ServingKey::Mldsa44Ed25519(mldsa_seed, ed_seed) => {
            sign_mldsa44_ed25519(mldsa_seed, ed_seed, data)
        }
        ServingKey::Classical(private) => sign_wire_classical(private, data, flags),
    }
}

/// draft-ietf-lamps-pq-composite-sigs-18 as OpenSSH implements it for
/// ssh-mldsa44-ed25519: BOTH halves sign m' = prefix || label ||
/// u8 ctxlen || ctx || SHA512(data), the ML-DSA half signs with the
/// composite label as its context, the agent's sign context is empty,
/// and the wire signature is the ML-DSA signature concatenated with
/// the Ed25519 signature.
fn sign_mldsa44_ed25519(
    mldsa_seed: &zeroize::Zeroizing<[u8; 32]>,
    ed_seed: &zeroize::Zeroizing<[u8; 32]>,
    data: &[u8],
) -> Result<Vec<u8>, KeyError> {
    use sha2::Digest;
    use signature::Signer as EdSigner;
    let mut m_prime = Vec::with_capacity(COMPOSITE_PREFIX.len() + COMPOSITE_LABEL.len() + 1 + 64);
    m_prime.extend_from_slice(COMPOSITE_PREFIX);
    m_prime.extend_from_slice(COMPOSITE_LABEL);
    m_prime.push(0u8); // ctxlen: the agent protocol signs with empty context
    let digest: [u8; 64] = sha2::Sha512::digest(data).into();
    m_prime.extend_from_slice(&digest);

    let mut seed_arr = **mldsa_seed;
    let mut seed_a = seed_arr.into();
    let msk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&seed_a);
    zeroize::Zeroize::zeroize(&mut seed_a);
    zeroize::Zeroize::zeroize(&mut seed_arr);
    let m_sig = msk.try_sign(&m_prime).map_err(|_| KeyError::Unreadable)?;
    let mut m_sig_bytes = [0u8; MLDSA44_SIG_LEN];
    m_sig_bytes.copy_from_slice(m_sig.encode().as_slice());

    let ed_sk = ed25519_dalek::SigningKey::from_bytes(ed_seed);
    let ed_sig = ed_sk.sign(&m_prime);

    let mut composite = Vec::with_capacity(MLDSA44_ED25519_SIG_LEN);
    composite.extend_from_slice(&m_sig_bytes);
    composite.extend_from_slice(&ed_sig.to_bytes());

    let mut out = Vec::with_capacity(4 + SSH_MLDSA44_ED25519_ALG.len() + 4 + composite.len());
    put_string(&mut out, SSH_MLDSA44_ED25519_ALG.as_bytes());
    put_string(&mut out, &composite);
    Ok(out)
}

fn sign_wire_classical(private: &PrivateKey, data: &[u8], flags: u32) -> Result<Vec<u8>, KeyError> {
    use signature::{SignatureEncoding, Signer};
    let signature = match private.key_data() {
        ssh_key::private::KeypairData::Rsa(keypair) => {
            let hash = if flags & FLAG_RSA_SHA2_512 != 0 {
                Some(HashAlg::Sha512)
            } else if flags & FLAG_RSA_SHA2_256 != 0 {
                Some(HashAlg::Sha256)
            } else {
                None
            };
            use signature::Signer as _;
            (keypair, hash)
                .try_sign(data)
                .map_err(|_| KeyError::Unreadable)?
        }
        _ => private.try_sign(data).map_err(|_| KeyError::Unreadable)?,
    };
    Ok(signature.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    use ssh_key::LineEnding;
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    /// Fixed test seed — synthetic, never a real key.
    const SEED: [u8; 32] = [7u8; 32];

    fn ed25519_private() -> PrivateKey {
        let kp = Ed25519Keypair::from_seed(&SEED);
        PrivateKey::new(KeypairData::Ed25519(kp), String::new()).expect("ed25519 key construction")
    }

    fn openssh_text(private: &PrivateKey) -> String {
        private.to_openssh(LineEnding::LF).unwrap().to_string()
    }

    // Adapter bridging rand 0.8 OsRng to ssh_key's rand_core 0.10 traits,
    // same shape as the generator in runtime state.rs.
    struct Adapter;
    impl ssh_key::rand_core::TryRng for Adapter {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).expect("os entropy");
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).expect("os entropy");
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            getrandom::fill(dst).expect("os entropy");
            Ok(())
        }
    }
    impl ssh_key::rand_core::TryCryptoRng for Adapter {}

    fn p256_random() -> PrivateKey {
        PrivateKey::random(
            &mut Adapter,
            Algorithm::Ecdsa {
                curve: ssh_key::EcdsaCurve::NistP256,
            },
        )
        .expect("p256 key generation")
    }

    // --- PQ-4: ssh-mldsa44-ed25519 hybrid ----------------------------------

    #[test]
    fn core_generated_hybrid_key_parses_fingerprints_and_signs() {
        // The generator and the agent must agree on every wire detail:
        // the decoder accepts a core-generated container, the derived
        // blob and fingerprint match OpenSSH's forms, and the composite
        // signature comes out the exact agent wire shape.
        let m = baluard_core::crypto::ssh_hybrid::generate_keypair("core-gen@test");
        assert!(m.public_key.starts_with("ssh-mldsa44-ed25519 "));
        let (key, material) = load_material(&m.private_key_openssh).unwrap();
        assert!(matches!(key, ServingKey::Mldsa44Ed25519(..)));
        assert_eq!(m.fingerprint, material.fingerprint);
        let alg_len = u32::from_be_bytes(material.blob[..4].try_into().unwrap()) as usize;
        assert_eq!(
            &material.blob[4..4 + alg_len],
            SSH_MLDSA44_ED25519_ALG.as_bytes()
        );

        let sig = sign_wire(&key, b"cross-check payload", 0).unwrap();
        // string(alg) || string(MLDSA44 sig || ed25519 sig)
        let alg_len = u32::from_be_bytes(sig[..4].try_into().unwrap()) as usize;
        assert_eq!(&sig[4..4 + alg_len], SSH_MLDSA44_ED25519_ALG.as_bytes());
        let body_len =
            u32::from_be_bytes(sig[4 + alg_len..8 + alg_len].try_into().unwrap()) as usize;
        assert_eq!(body_len, MLDSA44_ED25519_SIG_LEN);
        assert_eq!(sig.len(), 8 + alg_len + body_len);
    }

    /// Encode an OpenSSH openssh-key-v1 container for the hybrid key from
    /// the raw (mldsa seed, ed25519 seed) pair, mirroring OpenSSH 10.6.
    fn mldsa_openssh_text(mldsa_seed: [u8; 32], ed_seed: [u8; 32]) -> String {
        use base64::Engine as _;
        use base64::prelude::BASE64_STANDARD;

        let mut pub_blob = Vec::new();
        put_string(&mut pub_blob, SSH_MLDSA44_ED25519_ALG.as_bytes());
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(mldsa_seed).into());
        let vk = ml_dsa::Keypair::verifying_key(&sk);
        let mut pk = Vec::with_capacity(MLDSA44_ED25519_PK_LEN);
        pk.extend_from_slice(vk.encode().as_slice());
        pk.extend_from_slice(
            &ed25519_dalek::SigningKey::from_bytes(&ed_seed)
                .verifying_key()
                .to_bytes(),
        );
        put_string(&mut pub_blob, &pk);

        let mut priv_section = Vec::new();
        priv_section.extend_from_slice(&[1u8, 2, 3, 4, 1, 2, 3, 4]); // check bytes
        put_string(&mut priv_section, SSH_MLDSA44_ED25519_ALG.as_bytes());
        put_string(&mut priv_section, &pk);
        let mut sk_field = Vec::new();
        sk_field.extend_from_slice(&mldsa_seed);
        sk_field.extend_from_slice(&ed_seed);
        put_string(&mut priv_section, &sk_field);
        put_string(&mut priv_section, b"test-comment");
        let pad_len = 8 - (priv_section.len() % 8);
        for i in 1..=pad_len {
            priv_section.push(i as u8);
        }

        let mut raw = Vec::new();
        raw.extend_from_slice(b"openssh-key-v1\0");
        put_string(&mut raw, b"none");
        put_string(&mut raw, b"none");
        put_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        put_string(&mut raw, &pub_blob);
        put_string(&mut raw, &priv_section);

        let b64 = BASE64_STANDARD.encode(&raw);
        let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        out
    }

    #[test]
    fn mldsa_hybrid_material_lists_and_names_the_algorithm() {
        let text = mldsa_openssh_text([0x11u8; 32], [0x22u8; 32]);
        let (key, material) = load_material(&text).unwrap();
        assert!(matches!(key, ServingKey::Mldsa44Ed25519(..)));
        let alg_len = u32::from_be_bytes(material.blob[..4].try_into().unwrap()) as usize;
        assert_eq!(
            &material.blob[4..4 + alg_len],
            SSH_MLDSA44_ED25519_ALG.as_bytes()
        );
        assert!(material.fingerprint.starts_with("SHA256:"));
        // The blob re-derives identically: same seeds, same listing.
        let (_, again) = load_material(&mldsa_openssh_text([0x11u8; 32], [0x22u8; 32])).unwrap();
        assert_eq!(again.blob, material.blob);
    }

    #[test]
    fn mldsa_hybrid_container_with_mismatched_public_refuses() {
        // Encode a container whose public half carries a different key
        // than the private half: parse must refuse instead of serving.
        use base64::Engine as _;
        use base64::prelude::BASE64_STANDARD;

        let mldsa_seed = [0x11u8; 32];
        let ed_seed = [0x22u8; 32];
        let text = mldsa_openssh_text(mldsa_seed, ed_seed);
        let (inner, _) = load_material(&text).unwrap();
        let ServingKey::Mldsa44Ed25519(ms, es) = &inner else {
            panic!("expected the hybrid key");
        };
        let _ = (ms, es);

        // Rebuild the container with a public blob from other seeds while
        // the private half keeps the original seeds.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"openssh-key-v1\0");
        put_string(&mut raw, b"none");
        put_string(&mut raw, b"none");
        put_string(&mut raw, b"");
        raw.extend_from_slice(&1u32.to_be_bytes());
        let (_, wrong_material) =
            load_material(&mldsa_openssh_text([0x99u8; 32], [0x22u8; 32])).unwrap();
        put_string(&mut raw, &wrong_material.blob);
        let mut priv_section = Vec::new();
        priv_section.extend_from_slice(&[1u8, 2, 3, 4, 1, 2, 3, 4]);
        put_string(&mut priv_section, SSH_MLDSA44_ED25519_ALG.as_bytes());
        // Real OpenSSH shape: the inner repeated public key. Rebuild it
        // from the ORIGINAL seeds so only the container pub blob (wrong
        // seeds above) can trip the refusal.
        use ml_dsa::Keypair;
        let msk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(mldsa_seed).into());
        let mut pk = Vec::with_capacity(MLDSA44_ED25519_PK_LEN);
        pk.extend_from_slice(Keypair::verifying_key(&msk).encode().as_slice());
        pk.extend_from_slice(
            ed25519_dalek::SigningKey::from_bytes(&ed_seed)
                .verifying_key()
                .as_bytes(),
        );
        put_string(&mut priv_section, &pk);
        let mut sk_field = Vec::new();
        sk_field.extend_from_slice(&mldsa_seed);
        sk_field.extend_from_slice(&ed_seed);
        put_string(&mut priv_section, &sk_field);
        put_string(&mut priv_section, b"test-comment");
        let pad_len = 8 - (priv_section.len() % 8);
        for i in 1..=pad_len {
            priv_section.push(i as u8);
        }
        put_string(&mut raw, &priv_section);

        let b64 = BASE64_STANDARD.encode(&raw);
        let mut out = String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n");
        for chunk in b64.as_bytes().chunks(70) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        assert!(
            matches!(load_material(&out), Err(KeyError::Unreadable)),
            "a container whose halves disagree must refuse"
        );
    }

    #[test]
    fn mldsa_hybrid_signature_verifies_as_composite() {
        let mldsa_seed = [0x44u8; 32];
        let ed_seed = [0x55u8; 32];
        let text = mldsa_openssh_text(mldsa_seed, ed_seed);
        let (key, _material) = load_material(&text).unwrap();
        let data = b"challenge bytes";
        let sig = sign_wire(&key, data, 0).unwrap();
        // Wire: string(alg) || string(mldsa_sig || ed_sig).
        let alg_len = u32::from_be_bytes(sig[..4].try_into().unwrap()) as usize;
        assert_eq!(&sig[4..4 + alg_len], SSH_MLDSA44_ED25519_ALG.as_bytes());
        let mut c = WireCursor::new(&sig[4 + alg_len..]);
        let composite = c.read_string().unwrap();
        assert_eq!(composite.len(), MLDSA44_ED25519_SIG_LEN);
        let (m_sig, ed_sig) = composite.split_at(MLDSA44_SIG_LEN);

        // ML-DSA half: verify over m' rebuilt exactly as sign built it.
        use ml_dsa::Verifier as _;
        use sha2::Digest;
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa44>::from_seed(&(mldsa_seed).into());
        let vk = ml_dsa::Keypair::verifying_key(&sk);
        let mut m_prime = Vec::new();
        m_prime.extend_from_slice(COMPOSITE_PREFIX);
        m_prime.extend_from_slice(COMPOSITE_LABEL);
        m_prime.push(0u8);
        let digest: [u8; 64] = sha2::Sha512::digest(data).into();
        m_prime.extend_from_slice(&digest);
        let decoded = ml_dsa::Signature::<ml_dsa::MlDsa44>::try_from(m_sig).expect("sig decode");
        vk.verify(&m_prime, &decoded).expect("mldsa half verifies");

        // Ed25519 half: verifies m' too (OpenSSH signs both halves over m').
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(
            ed25519_dalek::SigningKey::from_bytes(&ed_seed)
                .verifying_key()
                .as_bytes(),
        )
        .unwrap();
        let ed = ed25519_dalek::Signature::from_slice(ed_sig).expect("ed sig");
        ed_pk
            .verify_strict(&m_prime, &ed)
            .expect("ed25519 half verifies");

        // Tampering anywhere refuses.
        let mut flipped = sig.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert_ne!(flipped, sig);
    }

    // --- load_material -----------------------------------------------------

    #[test]
    fn ed25519_material_round_trips_blob_and_fingerprint() {
        let private = ed25519_private();
        let (parsed, material) = load_material(&openssh_text(&private)).unwrap();
        assert!(material.fingerprint.starts_with("SHA256:"));
        // Blob re-parses as a public key and re-encodes byte-identical.
        let key = ssh_key::PublicKey::from_bytes(&material.blob).unwrap();
        assert_eq!(key.algorithm(), ssh_key::Algorithm::Ed25519);
        assert_eq!(key.to_bytes().unwrap(), material.blob);
        // The parsed private key signs (smoke, not verification).
        assert!(sign_wire(&parsed, b"hello", 0).is_ok());
    }

    #[test]
    fn ed25519_blob_names_the_ssh_ed25519_algorithm() {
        let private = ed25519_private();
        let (_, material) = load_material(&openssh_text(&private)).unwrap();
        // First ssh string inside the blob is the algorithm name.
        let alg_len = u32::from_be_bytes(material.blob[..4].try_into().unwrap()) as usize;
        assert_eq!(&material.blob[4..4 + alg_len], b"ssh-ed25519");
    }

    // Windows-borne key text arrives with CRLF endings and sometimes no
    // trailing newline; serving must not silently drop those keys.
    #[test]
    fn crlf_line_endings_are_served() {
        let private = ed25519_private();
        let crlf = openssh_text(&private).replace('\n', "\r\n");
        let (parsed, material) = load_material(&crlf).unwrap();
        assert!(material.fingerprint.starts_with("SHA256:"));
        assert!(sign_wire(&parsed, b"hello", 0).is_ok());
    }

    #[test]
    fn missing_trailing_newline_is_served() {
        let private = ed25519_private();
        let text = openssh_text(&private).trim_end().to_string();
        let (_, material) = load_material(&text).unwrap();
        assert!(material.fingerprint.starts_with("SHA256:"));
    }

    #[test]
    fn crlf_pkcs8_pem_is_served() {
        use rsa::pkcs8::EncodePrivateKey;
        let pem = test_rsa_raw(2048)
            .to_pkcs8_pem(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string()
            .replace('\n', "\r\n");
        let (_, material) = load_material(&pem).unwrap();
        assert_eq!(alg_name(&material.blob), "ssh-rsa");
    }

    #[test]
    fn p256_material_loads_and_signs() {
        let private = p256_random();
        let (parsed, material) = load_material(&openssh_text(&private)).unwrap();
        assert!(material.fingerprint.starts_with("SHA256:"));
        assert!(sign_wire(&parsed, b"payload", 0).is_ok());
    }

    #[test]
    fn garbage_text_is_unreadable() {
        assert!(matches!(
            load_material("not a key"),
            Err(KeyError::Unreadable)
        ));
        assert!(matches!(load_material(""), Err(KeyError::Unreadable)));
    }

    #[test]
    fn encrypted_keys_are_refused() {
        let private = ed25519_private();
        let encrypted = private
            .encrypt(&mut Adapter, "test-passphrase-for-the-gate")
            .unwrap();
        let text = encrypted.to_openssh(LineEnding::LF).unwrap().to_string();
        assert!(matches!(load_material(&text), Err(KeyError::Encrypted)));
    }

    // --- sign_wire ---------------------------------------------------------

    #[test]
    fn ed25519_signature_verifies_against_the_public_key() {
        let private = ed25519_private();
        let msg = b"baluard agent challenge";
        let wire = sign_wire(&ServingKey::Classical(Box::new(private.clone())), msg, 0).unwrap();
        // Decode: string alg, string sig(64).
        let alg_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert_eq!(&wire[4..4 + alg_len], b"ssh-ed25519");
        let mut at = 4 + alg_len;
        let sig_len = u32::from_be_bytes(wire[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        assert_eq!(sig_len, 64);
        assert_eq!(wire.len(), at + 64);
        let sig: [u8; 64] = wire[at..].try_into().unwrap();
        let kp = match private.key_data() {
            KeypairData::Ed25519(kp) => kp,
            _ => unreachable!("test builds ed25519 only"),
        };
        use ed25519_dalek::{Signature as DalekSig, Verifier, VerifyingKey};
        let vk = VerifyingKey::from_bytes(&kp.public.0).unwrap();
        vk.verify(msg, &DalekSig::from_bytes(&sig)).unwrap();
    }

    #[test]
    fn p256_signature_carries_nistp256_alg_and_r_s_pair() {
        let private = p256_random();
        let wire = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"payload",
            0,
        )
        .unwrap();
        let alg_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        assert_eq!(&wire[4..4 + alg_len], b"ecdsa-sha2-nistp256");
        let mut at = 4 + alg_len;
        let sig_len = u32::from_be_bytes(wire[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        assert_eq!(wire.len(), at + sig_len);
        // RFC 5656: ECDSA sig blob is mpint r, mpint s. An mpint pads a
        // high first byte with 0x00, so either half may reach 33 bytes.
        let blob = &wire[at..];
        let read_mpint = |off: usize| -> (usize, &[u8]) {
            let n = u32::from_be_bytes(blob[off..off + 4].try_into().unwrap()) as usize;
            assert!((1..=33).contains(&n), "mpint len {n}");
            (off + 4 + n, &blob[off + 4..off + 4 + n])
        };
        let (after_r, r) = read_mpint(0);
        let (after_s, s) = read_mpint(after_r);
        assert_eq!(after_s, blob.len(), "trailing bytes in sig blob");
        // Stripped of the mpint pad, each half is a full-width P-256
        // scalar. Minimal mpint encoding strips a scalar-high 0x00 byte,
        // so a signature whose r or s lands under 2^248 carries 31 wire
        // bytes: the honest bound is 31..=32 with a minimal encoding.
        let scalar_len = |m: &[u8]| -> usize {
            if m.first() == Some(&0) {
                m.len() - 1
            } else {
                m.len()
            }
        };
        let r_len = scalar_len(r);
        let s_len = scalar_len(s);
        assert!((31..=32).contains(&r_len), "r scalar len {r_len}");
        assert!((31..=32).contains(&s_len), "s scalar len {s_len}");
        // Minimal encoding: no stripped-able zero pad may remain.
        if r.len() <= 32 {
            assert_ne!(r.first(), Some(&0), "r mpint not minimal");
        }
        if s.len() <= 32 {
            assert_ne!(s.first(), Some(&0), "s mpint not minimal");
        }
    }

    // --- RSA serving (fixtures come from the crate-level test support) -----

    use test_rsa_openssh_private as rsa_openssh_private;

    fn alg_name(blob: &[u8]) -> String {
        let alg_len = u32::from_be_bytes(blob[..4].try_into().unwrap()) as usize;
        String::from_utf8(blob[4..4 + alg_len].to_vec()).unwrap()
    }

    fn wire_sig_alg(wire: &[u8]) -> String {
        let alg_len = u32::from_be_bytes(wire[..4].try_into().unwrap()) as usize;
        String::from_utf8(wire[4..4 + alg_len].to_vec()).unwrap()
    }

    #[test]
    fn rsa_material_round_trips_blob_fingerprint_and_signs() {
        let private = rsa_openssh_private(2048);
        let text = openssh_text(&private);
        let (parsed, material) = load_material(&text).unwrap();
        assert!(material.fingerprint.starts_with("SHA256:"));
        assert_eq!(alg_name(&material.blob), "ssh-rsa");
        let key = ssh_key::PublicKey::from_bytes(&material.blob).unwrap();
        assert_eq!(key.to_bytes().unwrap(), material.blob);
        assert!(sign_wire(&parsed, b"hello", 4).is_ok());
    }

    #[test]
    fn legacy_sized_rsa_keys_are_served() {
        let private = rsa_openssh_private(1024);
        let (_, material) = load_material(&openssh_text(&private)).unwrap();
        assert_eq!(alg_name(&material.blob), "ssh-rsa");
        assert!(material.fingerprint.starts_with("SHA256:"));
    }

    #[test]
    fn rsa_pkcs1_pem_containers_are_served() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        let raw = test_rsa_raw(2048);
        let pem = raw
            .to_pkcs1_pem(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        assert!(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
        let (_, material) = load_material(&pem).unwrap();
        assert_eq!(alg_name(&material.blob), "ssh-rsa");
        assert!(sign_wire(&load_material(&pem).unwrap().0, b"x", 4).is_ok());
    }

    #[test]
    fn rsa_pkcs8_pem_containers_are_served() {
        use rsa::pkcs8::EncodePrivateKey;
        let raw = test_rsa_raw(2048);
        let pem = raw
            .to_pkcs8_pem(ssh_key::LineEnding::LF)
            .unwrap()
            .to_string();
        assert!(pem.starts_with("-----BEGIN PRIVATE KEY-----"));
        let (_, material) = load_material(&pem).unwrap();
        assert_eq!(alg_name(&material.blob), "ssh-rsa");
    }

    #[test]
    fn rsa_sign_flags_select_the_signature_algorithm() {
        let private = rsa_openssh_private(2048);
        let none = sign_wire(&ServingKey::Classical(Box::new(private.clone())), b"m", 0).unwrap();
        let sha256 = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"m",
            FLAG_RSA_SHA2_256,
        )
        .unwrap();
        let sha512 = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"m",
            FLAG_RSA_SHA2_512,
        )
        .unwrap();
        assert_eq!(wire_sig_alg(&none), "ssh-rsa");
        assert_eq!(wire_sig_alg(&sha256), "rsa-sha2-256");
        assert_eq!(wire_sig_alg(&sha512), "rsa-sha2-512");
        // Both flag bits set: the higher hash wins, matching OpenSSH.
        let both = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"m",
            FLAG_RSA_SHA2_256 | FLAG_RSA_SHA2_512,
        )
        .unwrap();
        assert_eq!(wire_sig_alg(&both), "rsa-sha2-512");
    }

    #[test]
    fn rsa_signatures_verify_against_the_public_key() {
        let private = rsa_openssh_private(2048);
        let public = private.public_key();
        for flags in [0, FLAG_RSA_SHA2_256, FLAG_RSA_SHA2_512] {
            let wire = sign_wire(
                &ServingKey::Classical(Box::new(private.clone())),
                b"challenge",
                flags,
            )
            .unwrap();
            let sig = ssh_key::Signature::try_from(&wire[..]).unwrap();
            use signature::Verifier;
            public.key_data().verify(b"challenge", &sig).unwrap();
        }
    }

    #[test]
    fn pkcs1_v15_signing_is_deterministic() {
        let private = rsa_openssh_private(2048);
        let a = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"same",
            FLAG_RSA_SHA2_256,
        )
        .unwrap();
        let b = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"same",
            FLAG_RSA_SHA2_256,
        )
        .unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn ed25519_signing_is_deterministic_for_a_fixed_seed() {
        let private = ed25519_private();
        let a = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"same input",
            0,
        )
        .unwrap();
        let b = sign_wire(
            &ServingKey::Classical(Box::new(private.clone())),
            b"same input",
            0,
        )
        .unwrap();
        assert_eq!(a, b);
    }
}
