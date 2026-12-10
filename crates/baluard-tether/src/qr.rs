//! The pairing QR payload (pairing note steps 1 and 2): a raw CBOR map
//! rendered in QR byte mode, no base64 wrapper.
//!
//! Schema (canonical key order, RFC 8949 encoded-byte sort):
//! `v` (uint, protocol version), `rid` (16 bytes), `suite` (uint),
//! `secret` (16 bytes), `relays` (1..3 `wss://` texts), `ext_alg`
//! (uint), `ext_key` (32-byte Ed25519 or 65-byte P-256 SEC1).
//!
//! Decode rejects rather than truncates: over-cap input, unknown or
//! duplicate keys, missing keys, tags, indefinite lengths, non-minimal
//! arguments, wrong types, and invalid relay URLs all fail the whole
//! parse.

use std::fmt;

use crate::cbor::{
    CborError, Reader, write_array_header, write_bytes, write_map_header, write_text, write_uint,
};
use crate::params::{
    ED25519_KEY_LEN, EXT_ALG_ED25519, EXT_ALG_P256, P256_KEY_LEN, QR_PROTOCOL_VERSION, SUITE_V1,
};

/// Total payload cap for the QR byte-mode render (pairing note step 1).
pub const MAX_QR_BYTES: usize = 768;
/// Per-endpoint URL cap; a longer URL is a rejection, never a truncation.
pub const MAX_RELAY_URL: usize = 128;
/// Relay endpoint count upper bound.
pub const MAX_RELAYS: usize = 3;

/// Identity public key lengths by algorithm.
/// Map keys in canonical order (encoded-byte sort: length, then bytes).
const KEY_V: &str = "v";
const KEY_RID: &str = "rid";
const KEY_SUITE: &str = "suite";
const KEY_SECRET: &str = "secret";
const KEY_RELAYS: &str = "relays";
const KEY_EXT_ALG: &str = "ext_alg";
const KEY_EXT_KEY: &str = "ext_key";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QrError {
    Cbor(CborError),
    /// The encoded payload exceeds [`MAX_QR_BYTES`].
    Oversize,
    /// The protocol version is not [`QR_PROTOCOL_VERSION`].
    UnsupportedVersion(u64),
    /// The suite id is not [`SUITE_V1`].
    UnsupportedSuite(u64),
    /// The identity algorithm id is neither Ed25519 nor P-256.
    UnsupportedExtAlg(u64),
    /// The identity key length does not match the algorithm.
    KeyLengthMismatch,
    /// The relay list is empty or exceeds [`MAX_RELAYS`].
    RelayCount(usize),
    /// A relay endpoint failed URL validation.
    RelayUrl(String),
}

impl fmt::Display for QrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QrError::Cbor(e) => write!(f, "{e}"),
            QrError::Oversize => write!(f, "qr payload exceeds {} bytes", MAX_QR_BYTES),
            QrError::UnsupportedVersion(v) => write!(f, "unsupported qr version {v}"),
            QrError::UnsupportedSuite(s) => write!(f, "unsupported suite {s}"),
            QrError::UnsupportedExtAlg(a) => write!(f, "unsupported identity algorithm {a}"),
            QrError::KeyLengthMismatch => {
                write!(f, "identity key length does not match the algorithm")
            }
            QrError::RelayCount(n) => write!(f, "relay count {n} outside 1..={MAX_RELAYS}"),
            QrError::RelayUrl(url) => write!(f, "invalid relay endpoint {url}"),
        }
    }
}

impl std::error::Error for QrError {}

impl From<CborError> for QrError {
    fn from(e: CborError) -> Self {
        QrError::Cbor(e)
    }
}

/// The full QR payload. `ext_key` length is checked against `ext_alg`.
#[derive(Clone, PartialEq, Eq)]
pub struct QrPayload {
    pub rid: [u8; 16],
    pub secret: [u8; 16],
    pub relays: Vec<String>,
    pub ext_alg: u8,
    pub ext_key: Vec<u8>,
}

// The QR secret never reaches logs: Debug redacts it.
impl std::fmt::Debug for QrPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QrPayload")
            .field("rid", &hex_short(&self.rid))
            .field("secret", &"[REDACTED]")
            .field("relays", &self.relays)
            .field("ext_alg", &self.ext_alg)
            .field("ext_key_len", &self.ext_key.len())
            .finish()
    }
}

fn hex_short(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl QrPayload {
    pub fn new_ed25519(
        rid: [u8; 16],
        secret: [u8; 16],
        relays: Vec<String>,
        ext_key: [u8; ED25519_KEY_LEN],
    ) -> Self {
        Self {
            rid,
            secret,
            relays,
            ext_alg: EXT_ALG_ED25519,
            ext_key: ext_key.to_vec(),
        }
    }

    /// Encodes the payload in canonical form, failing over cap.
    pub fn encode(&self) -> Result<Vec<u8>, QrError> {
        self.validate()?;
        let mut out = Vec::with_capacity(MAX_QR_BYTES);
        write_map_header(&mut out, 7);
        // Canonical key order: encoded-byte sort of the key texts.
        write_text(&mut out, KEY_V);
        write_uint(&mut out, QR_PROTOCOL_VERSION);
        write_text(&mut out, KEY_RID);
        write_bytes(&mut out, &self.rid);
        write_text(&mut out, KEY_SUITE);
        write_uint(&mut out, u64::from(SUITE_V1));
        write_text(&mut out, KEY_SECRET);
        write_bytes(&mut out, &self.secret);
        write_text(&mut out, KEY_RELAYS);
        write_array_header(&mut out, self.relays.len());
        for relay in &self.relays {
            write_text(&mut out, relay);
        }
        write_text(&mut out, KEY_EXT_ALG);
        write_uint(&mut out, u64::from(self.ext_alg));
        write_text(&mut out, KEY_EXT_KEY);
        write_bytes(&mut out, &self.ext_key);
        if out.len() > MAX_QR_BYTES {
            return Err(QrError::Oversize);
        }
        Ok(out)
    }

    /// Decodes with the strict rules from the pairing note step 2.
    pub fn decode(input: &[u8]) -> Result<Self, QrError> {
        if input.len() > MAX_QR_BYTES {
            return Err(QrError::Oversize);
        }
        let mut r = Reader::new(input);
        let count = r.map()?;
        let mut v: Option<u64> = None;
        let mut rid: Option<[u8; 16]> = None;
        let mut suite: Option<u64> = None;
        let mut secret: Option<[u8; 16]> = None;
        let mut relays: Option<Vec<String>> = None;
        let mut ext_alg: Option<u64> = None;
        let mut ext_key: Option<Vec<u8>> = None;
        for _ in 0..count {
            let key = r.text(1, 16)?;
            match key {
                KEY_V => {
                    if v.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_V)));
                    }
                    v = Some(r.uint_value()?);
                }
                KEY_RID => {
                    if rid.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_RID)));
                    }
                    let raw = r.bytes(16, 16)?;
                    rid = Some(raw.try_into().expect("length checked to 16"));
                }
                KEY_SUITE => {
                    if suite.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_SUITE)));
                    }
                    suite = Some(r.uint_value()?);
                }
                KEY_SECRET => {
                    if secret.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_SECRET)));
                    }
                    let raw = r.bytes(16, 16)?;
                    secret = Some(raw.try_into().expect("length checked to 16"));
                }
                KEY_RELAYS => {
                    if relays.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_RELAYS)));
                    }
                    let n = r.array()?;
                    let mut urls = Vec::with_capacity(n.min(MAX_RELAYS));
                    for _ in 0..n {
                        let url = r.text(1, MAX_RELAY_URL)?.to_owned();
                        let valid = validate_relay_url(&url).is_ok();
                        if !valid {
                            return Err(QrError::RelayUrl(url));
                        }
                        urls.push(url);
                    }
                    relays = Some(urls);
                }
                KEY_EXT_ALG => {
                    if ext_alg.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_EXT_ALG)));
                    }
                    ext_alg = Some(r.uint_value()?);
                }
                KEY_EXT_KEY => {
                    if ext_key.is_some() {
                        return Err(QrError::Cbor(CborError::DuplicateKey(KEY_EXT_KEY)));
                    }
                    ext_key = Some(r.bytes(ED25519_KEY_LEN, P256_KEY_LEN)?.to_vec());
                }
                unknown => return Err(QrError::Cbor(CborError::UnknownKey(unknown.to_owned()))),
            }
        }
        r.finish()?;
        let v = v.ok_or(QrError::Cbor(CborError::MissingKey(KEY_V)))?;
        let rid = rid.ok_or(QrError::Cbor(CborError::MissingKey(KEY_RID)))?;
        let suite = suite.ok_or(QrError::Cbor(CborError::MissingKey(KEY_SUITE)))?;
        let secret = secret.ok_or(QrError::Cbor(CborError::MissingKey(KEY_SECRET)))?;
        let relays = relays.ok_or(QrError::Cbor(CborError::MissingKey(KEY_RELAYS)))?;
        let ext_alg = ext_alg.ok_or(QrError::Cbor(CborError::MissingKey(KEY_EXT_ALG)))?;
        let ext_key = ext_key.ok_or(QrError::Cbor(CborError::MissingKey(KEY_EXT_KEY)))?;
        if v != QR_PROTOCOL_VERSION {
            return Err(QrError::UnsupportedVersion(v));
        }
        if suite != u64::from(SUITE_V1) {
            return Err(QrError::UnsupportedSuite(suite));
        }
        let ext_alg = u8::try_from(ext_alg).map_err(|_| QrError::UnsupportedExtAlg(ext_alg))?;
        if ext_alg != EXT_ALG_ED25519 && ext_alg != EXT_ALG_P256 {
            return Err(QrError::UnsupportedExtAlg(u64::from(ext_alg)));
        }
        let expected = match ext_alg {
            EXT_ALG_ED25519 => ED25519_KEY_LEN,
            _ => P256_KEY_LEN,
        };
        if ext_key.len() != expected {
            return Err(QrError::KeyLengthMismatch);
        }
        if relays.is_empty() || relays.len() > MAX_RELAYS {
            return Err(QrError::RelayCount(relays.len()));
        }
        Ok(Self {
            rid,
            secret,
            relays,
            ext_alg,
            ext_key,
        })
    }

    fn validate(&self) -> Result<(), QrError> {
        if self.relays.is_empty() || self.relays.len() > MAX_RELAYS {
            return Err(QrError::RelayCount(self.relays.len()));
        }
        for relay in &self.relays {
            if relay.len() > MAX_RELAY_URL {
                return Err(QrError::RelayUrl(relay.clone()));
            }
            validate_relay_url(relay).map_err(|_| QrError::RelayUrl(relay.clone()))?;
        }
        let expected = match self.ext_alg {
            EXT_ALG_ED25519 => ED25519_KEY_LEN,
            EXT_ALG_P256 => P256_KEY_LEN,
            _ => return Err(QrError::UnsupportedExtAlg(u64::from(self.ext_alg))),
        };
        if self.ext_key.len() != expected {
            return Err(QrError::KeyLengthMismatch);
        }
        Ok(())
    }
}

/// Validates a relay endpoint: `wss` scheme, non-empty host, optional
/// valid port, no userinfo, and no length surprises (the caller bounds
/// the total length).
fn validate_relay_url(url: &str) -> Result<(), ()> {
    // Plain ws:// is allowed only under the smoke feature: the local
    // relay smoke has no TLS front, and production builds never enable
    // it, keeping the wss-only QR invariant intact.
    let rest = url
        .strip_prefix("wss://")
        .or_else(|| {
            if cfg!(feature = "smoke-ws") {
                url.strip_prefix("ws://")
            } else {
                None
            }
        })
        .ok_or(())?;
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(());
    }
    // Userinfo would put credentials into a screen-rendered payload.
    if authority.contains('@') {
        return Err(());
    }
    // Optional port: split off the last colon segment. Bracketed IPv6
    // hosts keep their colons inside the brackets and are exempt.
    let (host, port) = match authority.rfind(':') {
        Some(idx) if !authority.starts_with('[') || authority.contains("]:") => {
            let (h, p) = authority.split_at(idx);
            (h, Some(&p[1..]))
        }
        _ => (authority, None),
    };
    if host.is_empty() {
        return Err(());
    }
    if let Some(port) = port {
        // Rust's integer parse accepts "+443"; relay URLs carry the
        // canonical decimal form only.
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(());
        }
        if port.parse::<u16>().is_err() {
            return Err(());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> QrPayload {
        QrPayload::new_ed25519(
            [1; 16],
            [2; 16],
            vec!["wss://relay.example.com".to_owned()],
            [3; 32],
        )
    }

    #[test]
    fn round_trips_ed25519() {
        let bytes = sample().encode().unwrap();
        assert!(bytes.len() <= MAX_QR_BYTES);
        assert_eq!(QrPayload::decode(&bytes).unwrap(), sample());
    }

    #[test]
    fn round_trips_p256() {
        let mut p = sample();
        p.ext_alg = EXT_ALG_P256;
        p.ext_key = vec![4; P256_KEY_LEN];
        let bytes = p.encode().unwrap();
        assert_eq!(QrPayload::decode(&bytes).unwrap(), p);
    }

    fn max_shaped() -> QrPayload {
        let mk = |i: usize| {
            let base = format!("wss://relay{i}.example.invalid/");
            format!("{base}{}", "p".repeat(MAX_RELAY_URL - base.len()))
        };
        QrPayload {
            rid: [0x11; 16],
            secret: [0x22; 16],
            relays: vec![mk(1), mk(2), mk(3)],
            ext_alg: EXT_ALG_P256,
            ext_key: vec![0x33; P256_KEY_LEN],
        }
    }

    #[test]
    fn max_shaped_fixture_is_locked() {
        // The extension screen-scan test (browser/shared qr-scan.test.js)
        // rebuilds this payload in JS against this exact hex; changing
        // the codec must change both.
        let p = max_shaped();
        let bytes = p.encode().unwrap();
        let fixture = "a7617601637269645011111111111111111111111111111111657375697465016673656372657450222222222222222222222222222222226672656c6179738378807773733a2f2f72656c6179312e6578616d706c652e696e76616c69642f70707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707078807773733a2f2f72656c6179322e6578616d706c652e696e76616c69642f70707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707078807773733a2f2f72656c6179332e6578616d706c652e696e76616c69642f707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070707070676578745f616c6702676578745f6b657958413333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333333";
        let fixture: Vec<u8> = (0..fixture.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&fixture[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(bytes, fixture);
        assert_eq!(QrPayload::decode(&fixture).unwrap(), p);
    }

    #[test]
    fn max_shaped_fits_the_cap() {
        assert!(max_shaped().encode().unwrap().len() <= MAX_QR_BYTES);
    }

    #[test]
    fn encoding_is_deterministic_and_canonical() {
        let a = sample().encode().unwrap();
        let b = sample().encode().unwrap();
        assert_eq!(a, b);
        // Canonical key order: 0xa7 map(7), then "v" first.
        assert_eq!(a[0], 0xa7);
        assert_eq!(&a[1..3], b"av");
    }

    #[test]
    fn max_shaped_payload_fits_the_cap() {
        let mut p = sample();
        p.relays = vec![
            format!("wss://{}", "r".repeat(128 - "wss://".len())),
            format!("wss://{}", "q".repeat(128 - "wss://".len())),
            format!("wss://{}", "s".repeat(128 - "wss://".len())),
        ];
        let bytes = p.encode().unwrap();
        assert!(bytes.len() <= MAX_QR_BYTES, "len {}", bytes.len());
        assert_eq!(QrPayload::decode(&bytes).unwrap(), p);
    }

    #[test]
    fn over_cap_input_is_rejected_not_truncated() {
        let junk = vec![0xa1u8; MAX_QR_BYTES + 1];
        assert_eq!(QrPayload::decode(&junk), Err(QrError::Oversize));
    }

    #[test]
    fn structurally_broken_maps_fail() {
        let bytes = sample().encode().unwrap();
        // Duplicate key: splice a second "v" pair at the front.
        let mut dup = bytes.clone();
        dup.splice(1..1, [0x61, b'v', 0x01]);
        assert!(matches!(
            QrPayload::decode(&dup),
            Err(QrError::Cbor(CborError::DuplicateKey(KEY_V)))
        ));
        // Unknown key.
        let mut unk = bytes.clone();
        unk.splice(1..1, [0x63, b'z', b'z', b'z', 0x01]);
        assert!(matches!(
            QrPayload::decode(&unk),
            Err(QrError::Cbor(CborError::UnknownKey(_)))
        ));
        // Missing key: drop the trailing ext_key pair (8-byte key text
        // plus the 34-byte encoding of a 32-byte string) and patch the
        // pair count.
        let mut cut = bytes[..bytes.len() - 42].to_vec();
        cut[0] = 0xa6;
        assert!(matches!(
            QrPayload::decode(&cut),
            Err(QrError::Cbor(CborError::MissingKey(KEY_EXT_KEY)))
        ));
        // Trailing garbage.
        let mut trail = bytes.clone();
        trail.push(0xff);
        assert!(matches!(
            QrPayload::decode(&trail),
            Err(QrError::Cbor(CborError::TrailingBytes))
        ));
        // Tag wrapped version.
        let mut tag = bytes.clone();
        tag.insert(3, 0xc1);
        assert!(matches!(
            QrPayload::decode(&tag),
            Err(QrError::Cbor(CborError::TagForbidden))
        ));
    }

    #[test]
    fn wrong_field_values_fail_closed() {
        let bytes = sample().encode().unwrap();
        // v is the first uint after key "v": position 3.
        let mut vv = bytes.clone();
        vv[3] = 0x02;
        assert!(matches!(
            QrPayload::decode(&vv),
            Err(QrError::UnsupportedVersion(2))
        ));
        // suite uint sits right after key text "suite".
        let suite_pos = bytes.windows(5).position(|w| w == *b"suite").unwrap() + 5;
        let mut ss = bytes.clone();
        ss[suite_pos] = 0x09;
        assert!(matches!(
            QrPayload::decode(&ss),
            Err(QrError::UnsupportedSuite(9))
        ));
    }

    #[test]
    fn key_length_must_match_the_algorithm() {
        let mut p = sample();
        p.ext_key = vec![3; 31];
        assert_eq!(p.encode(), Err(QrError::KeyLengthMismatch));
        let mut q = sample();
        q.ext_alg = EXT_ALG_P256;
        assert_eq!(q.encode(), Err(QrError::KeyLengthMismatch));
        let mut r = sample();
        r.ext_alg = 3;
        assert_eq!(r.encode(), Err(QrError::UnsupportedExtAlg(3)));
    }

    #[test]
    fn relay_list_bounds_hold() {
        let mut none = sample();
        none.relays.clear();
        assert_eq!(none.encode(), Err(QrError::RelayCount(0)));
        let mut four = sample();
        four.relays = vec!["wss://a".to_owned(); MAX_RELAYS + 1];
        assert_eq!(four.encode(), Err(QrError::RelayCount(MAX_RELAYS + 1)));
    }

    #[test]
    fn relay_urls_are_validated_strictly() {
        for bad in [
            "http://relay.example.com",
            "ws://relay.example.com",
            "wss://",
            "wss://user@relay.example.com",
            "wss://relay.example.com:99999",
            "wss://relay.example.com:",
        ] {
            let mut p = sample();
            p.relays = vec![bad.to_owned()];
            assert!(
                matches!(p.encode(), Err(QrError::RelayUrl(_))),
                "accepted {bad:?}"
            );
        }
        // A 129-char URL: a rejection, never a truncation, on both sides.
        let mut over = sample();
        let long = format!("wss://{}", "r".repeat(129 - "wss://".len()));
        over.relays = vec![long.clone()];
        assert_eq!(over.encode(), Err(QrError::RelayUrl(long)));
        let bytes = force_encode(&over);
        assert!(matches!(
            QrPayload::decode(&bytes),
            Err(QrError::Cbor(CborError::LengthOutOfBounds))
        ));
    }

    #[test]
    fn valid_url_shapes_pass() {
        for good in [
            "wss://relay.example.com",
            "wss://relay.example.com:443",
            "wss://relay.example.com/prefix",
            "wss://10.0.0.9:6010",
            "wss://[2001:db8::1]:443",
        ] {
            let mut p = sample();
            p.relays = vec![good.to_owned()];
            let bytes = p.encode().unwrap();
            assert_eq!(QrPayload::decode(&bytes).unwrap(), p, "rejected {good:?}");
        }
    }

    /// Encodes without validation, for decode-side rule tests.
    fn force_encode(p: &QrPayload) -> Vec<u8> {
        let mut out = Vec::new();
        write_map_header(&mut out, 7);
        write_text(&mut out, KEY_V);
        write_uint(&mut out, QR_PROTOCOL_VERSION);
        write_text(&mut out, KEY_RID);
        write_bytes(&mut out, &p.rid);
        write_text(&mut out, KEY_SUITE);
        write_uint(&mut out, u64::from(SUITE_V1));
        write_text(&mut out, KEY_SECRET);
        write_bytes(&mut out, &p.secret);
        write_text(&mut out, KEY_RELAYS);
        write_array_header(&mut out, p.relays.len());
        for relay in &p.relays {
            write_text(&mut out, relay);
        }
        write_text(&mut out, KEY_EXT_ALG);
        write_uint(&mut out, u64::from(p.ext_alg));
        write_text(&mut out, KEY_EXT_KEY);
        write_bytes(&mut out, &p.ext_key);
        out
    }
    #[test]
    fn debug_redacts_the_qr_secret() {
        let rendered = format!("{:?}", sample());
        assert!(rendered.contains("[REDACTED]"));
        let secret_hex: String = [2u8; 16].iter().map(|b| format!("{b:02x}")).collect();
        assert!(!rendered.contains(&secret_hex));
        assert!(!rendered.contains("020202"));
    }

    #[test]
    fn non_canonical_port_plus_sign_is_rejected() {
        // Rust's integer parse accepts "+443"; relay URLs carry the
        // canonical decimal form only.
        let mut qr = sample();
        qr.relays = vec!["wss://r.example:+443/t".into()];
        assert!(qr.validate().is_err());
        qr.relays = vec!["wss://r.example:8443/t".into()];
        assert!(qr.validate().is_ok());
    }
}

#[cfg(all(test, feature = "smoke-ws"))]
mod smoke_ws_tests {
    #[test]
    fn ws_scheme_is_accepted_under_the_smoke_feature() {
        let qr = crate::QrPayload::new_ed25519(
            [1u8; 16],
            [2u8; 16],
            vec!["ws://127.0.0.1:6099".to_string()],
            [3u8; 32],
        );
        let bytes = qr.encode().unwrap();
        let back = crate::QrPayload::decode(&bytes).unwrap();
        assert_eq!(back.relays, vec!["ws://127.0.0.1:6099".to_string()]);
    }
}
