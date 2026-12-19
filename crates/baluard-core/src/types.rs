//! Core types shared across modules.
//!
//! Canonical type definitions for IDs, key material wrappers, and enums.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

// ── Identifiers ──

/// Unique vault identifier, set at creation.
pub type VaultId = Uuid;

/// Unique cipher identifier (random UUID).
pub type CipherId = Uuid;

/// Unique device identifier (random UUID).
pub type DeviceId = Uuid;

/// Unique org identifier.
pub type OrgId = Uuid;

// ── Size Tiers (D8) ──

/// Cipher file size tiers with uniform padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Xs,
    S,
    M,
    L,
    Xl,
}

impl Tier {
    /// Reserved by the padding layer: a 4-byte LE length prefix ahead of
    /// the content. Tier selection must account for it or a content that
    /// is exactly `padded_size()` long silently truncates on pad and fails
    /// unpad (audit C4 boundary fix; also a latent cipher-path bug).
    pub const LENGTH_PREFIX: usize = 4;

    /// Padded size in bytes for this tier.
    pub const fn padded_size(&self) -> usize {
        match self {
            Tier::Xs => 5 * 1024,        // 5 KB
            Tier::S => 30 * 1024,        // 30 KB
            Tier::M => 100 * 1024,       // 100 KB
            Tier::L => 250 * 1024,       // 250 KB
            Tier::Xl => 2 * 1024 * 1024, // 2 MB
        }
    }

    /// Tier code string (used in AAD and filenames).
    pub const fn code(&self) -> &'static str {
        match self {
            Tier::Xs => "xs",
            Tier::S => "s",
            Tier::M => "m",
            Tier::L => "l",
            Tier::Xl => "xl",
        }
    }

    /// Select the smallest tier that fits `content_size` bytes PLUS the
    /// padding layer's length prefix (see [`Tier::LENGTH_PREFIX`]).
    pub fn fit(content_size: usize) -> Option<Self> {
        let tiers = [Tier::Xs, Tier::S, Tier::M, Tier::L, Tier::Xl];
        tiers
            .into_iter()
            .find(|t| content_size + Self::LENGTH_PREFIX <= t.padded_size())
    }
}

// ── Object Types (for AAD) ──

/// Object type discriminator used in AAD construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectType {
    Cipher,
    Meta,
    Keywrap,
    /// Attachment blobs (audit C4). Identified by the attachment UUID; the
    /// owning cipher UUID rides as an extra AAD field (see
    /// `build_attachment_aad`).
    Attachment,
}

impl ObjectType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            ObjectType::Cipher => "cipher",
            ObjectType::Meta => "meta",
            ObjectType::Keywrap => "keywrap",
            ObjectType::Attachment => "attachment",
        }
    }
}

// ── AEAD Envelope ──

/// AEAD envelope header fields (plaintext, outside the encrypted payload).
///
/// Per D3: `{version, alg_id, key_epoch, nonce, aad, ciphertext, tag}`.
/// Header fields are plaintext so the decryptor can select the correct key
/// before opening the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvelopeHeader {
    /// Envelope format version (currently 2).
    pub version: u8,
    /// AEAD algorithm identifier (0x0001 = AES-256-GCM).
    pub alg_id: u16,
    /// Root Key epoch that encrypted this payload.
    pub key_epoch: u64,
    /// Monotonic update sequence number (for rollback detection).
    pub update_seq: u64,
    /// Size tier (for cipher objects) or None for non-cipher objects.
    pub tier: Option<Tier>,
}

/// Complete AEAD envelope: header + encrypted payload.
#[derive(Debug, Clone)]
pub struct CipherEnvelope {
    pub header: EnvelopeHeader,
    /// 12-byte random nonce (fresh per write; see aead::build_random_nonce).
    pub nonce: [u8; 12],
    /// AAD bytes (SHA256 hash of context-binding fields).
    pub aad: Vec<u8>,
    /// AEAD ciphertext (includes Item Key + cipher content).
    pub ciphertext: Vec<u8>,
    /// 16-byte authentication tag.
    pub tag: [u8; 16],
}

// ── KDF Profiles (D2) ──

/// Argon2id security profiles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfProfile {
    /// Low-end mobile devices.
    MobileLow,
    /// Standard desktop/laptop.
    DesktopStd,
    /// High-end workstation.
    DesktopHigh,
}

impl KdfProfile {
    /// Default profile for deserialization fallback.
    fn default_value() -> Self {
        KdfProfile::DesktopStd
    }

    /// Memory in KiB for this profile.
    pub const fn memory_kib(&self) -> u32 {
        match self {
            KdfProfile::MobileLow => 32 * 1024,    // 32 MB
            KdfProfile::DesktopStd => 64 * 1024,   // 64 MB
            KdfProfile::DesktopHigh => 256 * 1024, // 256 MB
        }
    }

    /// Time cost (iterations).
    pub const fn time_cost(&self) -> u32 {
        match self {
            KdfProfile::MobileLow => 6,
            KdfProfile::DesktopStd => 3,
            KdfProfile::DesktopHigh => 4,
        }
    }

    /// Parallelism (lanes).
    pub const fn parallelism(&self) -> u32 {
        match self {
            KdfProfile::MobileLow => 4,
            KdfProfile::DesktopStd => 2,
            KdfProfile::DesktopHigh => 4,
        }
    }
}

/// Key-derivation algorithm a vault's stored parameters select. Stored in
/// kdf-params.json; an unknown variant fails deserialization closed, so a
/// vault written for an algorithm this build does not ship refuses to
/// derive instead of running Argon2id on foreign numbers and reporting a
/// wrong password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum KdfKind {
    #[default]
    Argon2id,
}

/// Full KDF parameters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Profile name is not serialized to prevent device class leakage.
    /// Deserialized from old vaults for backward compat, then ignored.
    #[serde(default = "KdfProfile::default_value", skip_serializing)]
    pub profile: KdfProfile,
    #[serde(default)]
    pub kdf: KdfKind,
    pub memory_kib: u32,
    pub time_cost: u32,
    pub parallelism: u32,
    /// 256-bit random salt (stored in plaintext vault header).
    #[serde(with = "hex_bytes")]
    pub salt: Vec<u8>,
    /// Random vault identity. Stored so a future salt rotation keeps the
    /// vault id (every AAD binds it); absent on pre-existing vaults, which
    /// keep deriving it from the salt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<Uuid>,
}

mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &Vec<u8>, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

impl KdfParams {
    /// Create params from a profile.
    pub fn from_profile(profile: KdfProfile) -> Self {
        Self {
            vault_id: None,
            kdf: KdfKind::Argon2id,
            memory_kib: profile.memory_kib(),
            time_cost: profile.time_cost(),
            parallelism: profile.parallelism(),
            profile,
            salt: Vec::new(), // Caller must set salt
        }
    }
}

// ── Theme Mode ──

/// Theme preference for the desktop UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Light,
    Dark,
    #[default]
    System,
}

impl<'de> serde::Deserialize<'de> for ThemeMode {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        match s.to_lowercase().as_str() {
            "light" => Ok(ThemeMode::Light),
            "dark" => Ok(ThemeMode::Dark),
            "system" => Ok(ThemeMode::System),
            _ => Err(serde::de::Error::custom(format!(
                "unknown theme: '{s}' (valid: light, dark, system)"
            ))),
        }
    }
}

// ── Epoch States (doc 03, Section 2) ──
// Defined in keys::epoch::EpochState. Re-exported here for convenience.
pub use crate::keys::epoch::EpochState;

// ── Cipher Types ──

/// URI match strategy for autofill/launch detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum UriMatchStrategy {
    /// Match based on domain (default).
    #[default]
    Domain,
    /// Match exact host.
    Host,
    /// Match if URI starts with the value.
    StartsWith,
    /// Exact match.
    Exact,
    /// Regex match.
    Regex,
    /// Never match.
    Never,
}

impl UriMatchStrategy {
    /// Parse from string with hard error on unknown values.
    pub fn from_str_strict(s: &str) -> Result<Self, String> {
        match s {
            "domain" => Ok(UriMatchStrategy::Domain),
            "host" => Ok(UriMatchStrategy::Host),
            "startsWith" => Ok(UriMatchStrategy::StartsWith),
            "exact" => Ok(UriMatchStrategy::Exact),
            "regex" => Ok(UriMatchStrategy::Regex),
            "never" => Ok(UriMatchStrategy::Never),
            _ => Err(format!("unknown URI match strategy: '{s}'")),
        }
    }
}

/// Autofill URI matching engine (Phase 6, plan D1/D4).
///
/// Direction: `matches(uri, target)` asks whether a vault entry URI (`uri`)
/// should be offered for a fill request target (`target`). Targets are either
/// web origins (`https://host/...`) or native app packages
/// (`androidapp://com.pkg`). An app target only ever matches an entry URI
/// carrying the same `androidapp://` package, never a web URI, and vice
/// versa: a crafted package can never harvest web-URI matches and a web page
/// can never surface credentials tagged for an app. Fail closed everywhere:
/// unparseable input, invalid regex, unknown TLD all mean "no match".
#[cfg(feature = "uri-match")]
impl UriMatchStrategy {
    pub fn matches(&self, uri: &str, target: &str) -> bool {
        self.matches_with(uri, target, &[])
    }

    /// Domain matching with user-defined equivalent domain groups on top of
    /// the bundled global list (Bitwarden equivalent-domains parity). Custom
    /// groups widen Domain-strategy matches only; every other strategy and
    /// all fail-closed rules are unchanged.
    pub fn matches_with(&self, uri: &str, target: &str, custom_groups: &[Vec<String>]) -> bool {
        if self == &UriMatchStrategy::Never {
            return false;
        }
        // Scheme isolation (plan D4, review finding #5): native app targets only
        // ever match androidapp:// entry URIs, and web URIs only match web
        // targets. Regex is pattern-land with no scheme semantics.
        if self != &UriMatchStrategy::Regex && is_androidapp(uri) != is_androidapp(target) {
            return false;
        }
        match self {
            UriMatchStrategy::Regex => regex_matches(uri, target),
            UriMatchStrategy::StartsWith => starts_with_matches(uri, target),
            UriMatchStrategy::Exact => exact_matches(uri, target),
            UriMatchStrategy::Host => host_matches(uri, target),
            UriMatchStrategy::Domain => domain_matches(uri, target, custom_groups),
            UriMatchStrategy::Never => false,
        }
    }
}

/// True when the string carries the native-app scheme (case-insensitive).
#[cfg(feature = "uri-match")]
fn is_androidapp(raw: &str) -> bool {
    raw.trim_start()
        .to_ascii_lowercase()
        .starts_with("androidapp://")
}

/// Global equivalent domains (Phase: Bitwarden parity, domain matching).
///
/// A bundled copy of Bitwarden's global equivalent-domains list: groups of
/// registrable domains that belong to the same brand/service (youtube.com /
/// google.com / gmail.com, apple.com / icloud.com, ...). Two hosts in the
/// same group are treated as equivalent under the Domain strategy, in
/// addition to strict eTLD+1 equality.
///
/// Provenance: Bitwarden's global equivalent domains (GPL-3.0), as a
/// faithfully maintained copy from the Vaultwarden project. Credit:
/// bitwarden.com. Refresh this file when Bitwarden updates their list.
#[cfg(feature = "uri-match")]
mod equivalence {
    use std::sync::OnceLock;

    #[derive(serde::Deserialize)]
    struct Group {
        domains: Vec<String>,
        #[serde(default)]
        excluded: bool,
    }

    fn groups() -> &'static [Group] {
        static GROUPS: OnceLock<Vec<Group>> = OnceLock::new();
        GROUPS.get_or_init(|| {
            serde_json::from_str(include_str!("resources/global_equivalent_domains.json"))
                .unwrap_or_default()
        })
    }

    /// Index of the equivalence group containing [host]'s registrable
    /// domain, if any. [host] must already be a bare lowercase host.
    pub(super) fn group_index(host: &str) -> Option<usize> {
        let registrable =
            super::registrable_domain(host).unwrap_or_else(|| host.to_ascii_lowercase());
        groups().iter().position(|g| {
            !g.excluded
                && g.domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(&registrable))
        })
    }

    /// True when both hosts belong to the same equivalence group.
    pub(super) fn same_group(a: &str, b: &str) -> bool {
        match (group_index(a), group_index(b)) {
            (Some(ga), Some(gb)) => ga == gb,
            _ => false,
        }
    }
}

/// Extract the host (punycode, port stripped, lowercased) of a URI-ish
/// string. Accepts full URLs (`https://a.b/c`), bare hosts (`a.b/c`), and
/// non-special schemes (`androidapp://com.pkg`). Returns None when no
/// parseable authority exists.
#[cfg(feature = "uri-match")]
fn uri_host(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // Bare hosts and schemeless strings: parse with an assumed scheme so the
    // url crate does the authority/port/punycode work for us.
    let parsed = url::Url::parse(s).or_else(|_| url::Url::parse(&format!("https://{s}")));
    parsed
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
}

/// Registrable domain (eTLD+1, punycode) of a host. None when the host IS a
/// public suffix or the suffix is unknown to the compiled PSL list.
#[cfg(feature = "uri-match")]
fn registrable_domain(host: &str) -> Option<String> {
    use public_suffix::EffectiveTLDProvider;
    public_suffix::DEFAULT_PROVIDER
        .effective_tld_plus_one(host)
        .ok()
        .map(str::to_ascii_lowercase)
}

/// Registrable domain of a WEB uri (None for the androidapp:// scheme,
/// unparseable input, or public-suffix hosts). The app-to-web matcher uses
/// this so a package-derived domain can never equal a native-app entry URI.
#[cfg(feature = "uri-match")]
pub fn web_uri_registrable(raw: &str) -> Option<String> {
    if is_androidapp(raw) {
        return None;
    }
    let host = uri_host(raw)?;
    registrable_domain(&host)
}

/// Common TLD labels accepted as the top label of a reversed package pair.
/// A generation hint only: candidates still face the PSL registrable check
/// and the user's explicit trust confirmation in the picker.
#[cfg(feature = "uri-match")]
const APP_TLD_HINTS: &[&str] = &[
    "com", "org", "net", "int", "edu", "gov", "mil", "io", "dev", "app", "ai", "co", "me", "tv",
    "xyz", "info", "cloud", "site", "online", "tech", "store", "us", "ca", "mx", "br", "ar", "cl",
    "pe", "uk", "de", "fr", "es", "pt", "it", "nl", "be", "ch", "at", "pl", "cz", "se", "no", "dk",
    "fi", "ie", "gr", "ru", "ua", "tr", "jp", "kr", "cn", "hk", "tw", "sg", "in", "au", "nz", "za",
    "il", "ae", "sa", "id", "th", "vn", "ph", "my", "ng", "ke", "eg",
];

/// Reverse-label web-domain candidates for an Android package name
/// (app-to-web matching, path B trust-on-first-use). `com.mybank.app`
/// yields `mybank.com`: adjacent label pairs where the lower label is a
/// known TLD and the pair is exactly a registrable domain per the PSL
/// (rejects `com.br`-style public suffixes). Candidates are hints that
/// widen what the PICKER may show after user trust; they never auto-match
/// and never cross the androidapp:// scheme boundary in the matcher.
#[cfg(feature = "uri-match")]
pub fn app_domain_candidates(package: &str) -> Vec<String> {
    let labels: Vec<String> = package
        .split('.')
        .map(|l| l.trim().to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .collect();
    if labels.len() < 2 {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for i in 0..labels.len() - 1 {
        if !APP_TLD_HINTS.contains(&labels[i].as_str()) {
            continue;
        }
        let cand = format!("{}.{}", labels[i + 1], labels[i]);
        // Exactly a registrable domain: public-suffix pairs (com.br) and
        // unknown-TLD guesses (app.mybank) fail this check.
        if registrable_domain(&cand).as_deref() == Some(cand.as_str()) && !out.contains(&cand) {
            out.push(cand);
        }
        if out.len() == 3 {
            break;
        }
    }
    out
}

/// Scheme + normalized authority + path/query. Lowercases scheme and host,
/// strips default ports, collapses the root path to a trailing slash. None
/// when the string carries no parseable authority (or is a bare host, which
/// cannot take part in full-URL comparisons).
#[cfg(feature = "uri-match")]
fn normalize_url(raw: &str) -> Option<String> {
    let s = raw.trim();
    let u = url::Url::parse(s).ok()?;
    let scheme = u.scheme();
    let host = u.host_str()?;
    // A schemeless input like "github.com/x" would have been "parsed" as a
    // scheme "github.com" above; refuse anything whose scheme contains a dot,
    // which no real scheme does.
    if scheme.contains('.') {
        return None;
    }
    let port = match u.port() {
        Some(p) if (scheme == "https" && p == 443) || (scheme == "http" && p == 80) => None,
        other => other,
    };
    let mut out = format!("{scheme}://{}", host.to_ascii_lowercase());
    if let Some(p) = port {
        out.push_str(&format!(":{p}"));
    }
    let path = u.path();
    if path != "/" {
        out.push_str(path);
    }
    if let Some(q) = u.query() {
        out.push('?');
        out.push_str(q);
    }
    Some(out)
}

#[cfg(feature = "uri-match")]
fn host_matches(uri: &str, target: &str) -> bool {
    match (uri_host(uri), uri_host(target)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(feature = "uri-match")]
fn domain_matches(uri: &str, target: &str, custom_groups: &[Vec<String>]) -> bool {
    match (uri_host(uri), uri_host(target)) {
        (Some(a), Some(b)) => match (registrable_domain(&a), registrable_domain(&b)) {
            (Some(ra), Some(rb)) => {
                ra == rb
                    || equivalence::same_group(&ra, &rb)
                    || custom_groups_match(custom_groups, &ra, &rb)
            }
            // A host that IS a public suffix (or unknown) has no registrable
            // domain; fall back to whole-host equality rather than matching
            // two unrelated single-label hosts.
            (None, None) => a == b,
            _ => false,
        },
        _ => false,
    }
}

/// True when one user-defined equivalent group covers BOTH registrable
/// domains (plan: user custom equivalent domains). Entries fold to their
/// own registrable domain, so a group entry portal.mybank.org covers
/// mybank.org. Empty groups never match.
fn custom_groups_match(groups: &[Vec<String>], ra: &str, rb: &str) -> bool {
    groups.iter().any(|group| {
        let covers = |registrable: &str| {
            group.iter().any(|entry| {
                // Sanitize: strip scheme/path the user may have pasted
                // (review finding #6), then fold to registrable domain.
                let bare = uri_host(entry).unwrap_or_else(|| entry.to_ascii_lowercase());
                registrable_domain(&bare).unwrap_or(bare) == registrable
            })
        };
        covers(ra) && covers(rb)
    })
}

#[cfg(feature = "uri-match")]
fn starts_with_matches(uri: &str, target: &str) -> bool {
    match (normalize_url(uri), normalize_url(target)) {
        (Some(a), Some(b)) => {
            if !b.starts_with(&a) {
                return false;
            }
            // Segment boundary: "x.com/app" must not match
            // "x.com/application". A trailing slash on the entry already
            // provides the boundary (review finding #4).
            a.ends_with('/')
                || b.len() == a.len()
                || matches!(
                    b.as_bytes().get(a.len()),
                    Some(b'/') | Some(b'?') | Some(b'#') | Some(b'&')
                )
        }
        _ => false,
    }
}

#[cfg(feature = "uri-match")]
fn exact_matches(uri: &str, target: &str) -> bool {
    match (normalize_url(uri), normalize_url(target)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(feature = "uri-match")]
fn regex_matches(uri: &str, target: &str) -> bool {
    // Entry URI is the pattern, case-insensitive over the raw target. An
    // invalid or hostile pattern (catastrophic backtracking is bounded by
    // regex-lite's size limits) fails closed to no match.
    regex_lite::Regex::new(uri)
        .map(|re| re.is_match(target.trim()))
        .unwrap_or(false)
}

/// A single URI with its match strategy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoginUri {
    pub uri: String,
    #[serde(default)]
    pub match_strategy: UriMatchStrategy,
}

impl LoginUri {
    pub fn new(uri: String) -> Self {
        Self {
            uri,
            match_strategy: UriMatchStrategy::default(),
        }
    }
}

/// Cipher type discriminator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum CipherType {
    #[default]
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    BankAccount,
    DriversLicense,
    Passport,
    SigningKey,
}

/// Favicon image persisted on a Login cipher, fetched at add/edit time when
/// the `fetch_favicons` setting is enabled. Encrypted under the item key as
/// part of `LoginData`. Public web data (not secret), but rides the existing
/// envelope so it syncs and rotates with the cipher.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FaviconData {
    /// Base64-encoded image bytes (PNG/JPEG/ICO/WEBP).
    pub data: String,
    /// MIME type, e.g. "image/png".
    pub mime: String,
}

/// Login-specific cipher data.
// Manual Debug: password/totp_uri are credentials.
impl std::fmt::Debug for LoginData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginData")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("uris", &self.uris)
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| "[REDACTED]"))
            .field("autofill_on_page_load", &self.autofill_on_page_load)
            .field("password_revision_date", &self.password_revision_date)
            .field("favicon", &self.favicon)
            .field("fido2_credentials", &self.fido2_credentials)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct LoginData {
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uris: Vec<LoginUri>,
    #[serde(default)]
    pub totp_uri: Option<String>,
    #[serde(default)]
    pub autofill_on_page_load: bool,
    #[serde(default)]
    pub password_revision_date: Option<u64>,
    /// Favicon for the first URI, fetched at add/edit time when enabled.
    /// `None` = not fetched / not a Login with URIs. Backward-compat: old
    /// envelopes without this field deserialize fine.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub favicon: Option<FaviconData>,
    /// FIDO2/WebAuthn passkeys embedded in this login cipher.
    /// Mirrors Bitwarden's `fido2Credentials[]` sub-array on Login items.
    /// A single Login can hold multiple passkeys (e.g., multiple devices
    /// registered for the same RP). `None` = no passkeys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fido2_credentials: Option<Vec<PasskeyData>>,
}

impl Zeroize for LoginData {
    fn zeroize(&mut self) {
        self.password.zeroize();
        self.totp_uri.zeroize();
    }
}

impl Drop for LoginData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Card-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct CardData {
    #[serde(default)]
    pub cardholder_name: Option<String>,
    #[serde(default)]
    pub brand: Option<String>,
    #[serde(default)]
    pub number: Option<String>,
    #[serde(default)]
    pub exp_month: Option<String>,
    #[serde(default)]
    pub exp_year: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

impl std::fmt::Debug for CardData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CardData")
            .field("cardholder_name", &self.cardholder_name)
            .field("brand", &self.brand)
            .field("number", &self.number.as_ref().map(|_| "[REDACTED]"))
            .field("exp_month", &self.exp_month)
            .field("exp_year", &self.exp_year)
            .field("code", &self.code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl Zeroize for CardData {
    fn zeroize(&mut self) {
        self.number.zeroize();
        self.code.zeroize();
    }
}

impl Drop for CardData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Identity-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct IdentityData {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub address1: Option<String>,
    #[serde(default)]
    pub address2: Option<String>,
    #[serde(default)]
    pub address3: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub ssn: Option<String>,
    #[serde(default)]
    pub passport_number: Option<String>,
    #[serde(default)]
    pub license_number: Option<String>,
}

impl std::fmt::Debug for IdentityData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityData")
            .field("title", &self.title)
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field("username", &self.username)
            .field("company", &self.company)
            .field("email", &self.email)
            .field("phone", &self.phone)
            .field("city", &self.city)
            .field("state", &self.state)
            .field("postal_code", &self.postal_code)
            .field("country", &self.country)
            .field("ssn", &self.ssn.as_ref().map(|_| "[REDACTED]"))
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl Zeroize for IdentityData {
    fn zeroize(&mut self) {
        self.ssn.zeroize();
        self.passport_number.zeroize();
        self.license_number.zeroize();
    }
}

impl Drop for IdentityData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// SSH Key-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct SshKeyData {
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub key_fingerprint: Option<String>,
    /// Per-key opt-in to the daemon's SSH-agent serve (D80 grant rules
    /// still gate every sign). Absent means off.
    #[serde(default)]
    pub serve_via_agent: bool,
}

impl std::fmt::Debug for SshKeyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshKeyData")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_key", &self.public_key)
            .field("key_fingerprint", &self.key_fingerprint)
            .field("serve_via_agent", &self.serve_via_agent)
            .finish()
    }
}

impl Zeroize for SshKeyData {
    fn zeroize(&mut self) {
        self.private_key.zeroize();
    }
}

impl Drop for SshKeyData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Signing key & certificate cipher data (D81). The private key and the
/// key passphrase are password-class: they ride full cipher reads exactly
/// like a Login password, never appear in metadata or bridge responses,
/// and zeroize on drop.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct SigningKeyData {
    /// The signing key material: a PEM block, base64 raw bytes, or an
    /// OpenPGP armored key, per `key_format`.
    #[serde(default)]
    pub private_key: Option<String>,
    /// Passphrase that decrypts `private_key` (PKCS#8/minisign/p12 class).
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    /// Leaf-first certificate chain, PEM-encoded.
    #[serde(default)]
    pub certificates: Vec<String>,
    #[serde(default)]
    pub key_format: KeyFormat,
    /// Earliest expiry across the chain (unix seconds). Recomputed from
    /// the certificates on save; None unless a leaf certificate parses.
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub fingerprint: Option<String>,
}

impl std::fmt::Debug for SigningKeyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKeyData")
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "passphrase",
                &self.passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("public_key", &self.public_key)
            .field("certificates_len", &self.certificates.len())
            .field("key_format", &self.key_format)
            .field("expires_at", &self.expires_at)
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

impl Zeroize for SigningKeyData {
    fn zeroize(&mut self) {
        if let Some(k) = self.private_key.as_mut() {
            k.zeroize();
        }
        if let Some(k) = self.passphrase.as_mut() {
            k.zeroize();
        }
    }
}

impl Drop for SigningKeyData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// How the stored key material is encoded. DER is normalized to PEM on
/// ingest (D81), so `base64` means raw key bytes and `openpgp` means an
/// ASCII-armored transferable key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub enum KeyFormat {
    #[default]
    Pem,
    Base64,
    OpenPgp,
}

/// Bank Account-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct BankAccountData {
    #[serde(default)]
    pub bank_name: Option<String>,
    #[serde(default)]
    pub name_on_account: Option<String>,
    #[serde(default)]
    pub account_type: Option<String>,
    #[serde(default)]
    pub account_number: Option<String>,
    #[serde(default)]
    pub routing_number: Option<String>,
    #[serde(default)]
    pub branch_number: Option<String>,
    #[serde(default)]
    pub pin: Option<String>,
    #[serde(default)]
    pub swift_code: Option<String>,
    #[serde(default)]
    pub iban: Option<String>,
    #[serde(default)]
    pub bank_contact_phone: Option<String>,
}

impl std::fmt::Debug for BankAccountData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BankAccountData")
            .field("bank_name", &self.bank_name)
            .field("name_on_account", &self.name_on_account)
            .field("account_type", &self.account_type)
            .field(
                "account_number",
                &self.account_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "routing_number",
                &self.routing_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("branch_number", &self.branch_number)
            .field("pin", &self.pin.as_ref().map(|_| "[REDACTED]"))
            .field("swift_code", &self.swift_code)
            .field("iban", &self.iban.as_ref().map(|_| "[REDACTED]"))
            .field("bank_contact_phone", &self.bank_contact_phone)
            .finish()
    }
}

impl Zeroize for BankAccountData {
    fn zeroize(&mut self) {
        self.account_number.zeroize();
        self.routing_number.zeroize();
        self.pin.zeroize();
        self.iban.zeroize();
    }
}

impl Drop for BankAccountData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Driver's License-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct DriversLicenseData {
    #[serde(default)]
    pub first_name: Option<String>,
    #[serde(default)]
    pub middle_name: Option<String>,
    #[serde(default)]
    pub last_name: Option<String>,
    #[serde(default)]
    pub date_of_birth: Option<String>,
    #[serde(default)]
    pub license_number: Option<String>,
    #[serde(default)]
    pub issuing_country: Option<String>,
    #[serde(default)]
    pub issuing_state: Option<String>,
    #[serde(default)]
    pub issue_date: Option<String>,
    #[serde(default)]
    pub expiration_date: Option<String>,
    #[serde(default)]
    pub issuing_authority: Option<String>,
    #[serde(default)]
    pub license_class: Option<String>,
}

impl std::fmt::Debug for DriversLicenseData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DriversLicenseData")
            .field("first_name", &self.first_name)
            .field("middle_name", &self.middle_name)
            .field("last_name", &self.last_name)
            .field(
                "license_number",
                &self.license_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field("issuing_country", &self.issuing_country)
            .field("issuing_state", &self.issuing_state)
            .finish()
    }
}

impl Zeroize for DriversLicenseData {
    fn zeroize(&mut self) {
        self.license_number.zeroize();
    }
}

impl Drop for DriversLicenseData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Passport-specific cipher data.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct PassportData {
    #[serde(default)]
    pub surname: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub date_of_birth: Option<String>,
    #[serde(default)]
    pub sex: Option<String>,
    #[serde(default)]
    pub birth_place: Option<String>,
    #[serde(default)]
    pub nationality: Option<String>,
    #[serde(default)]
    pub issuing_country: Option<String>,
    #[serde(default)]
    pub passport_number: Option<String>,
    #[serde(default)]
    pub passport_type: Option<String>,
    #[serde(default)]
    pub national_identification_number: Option<String>,
    #[serde(default)]
    pub issuing_authority: Option<String>,
    #[serde(default)]
    pub issue_date: Option<String>,
    #[serde(default)]
    pub expiration_date: Option<String>,
}

impl std::fmt::Debug for PassportData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassportData")
            .field("surname", &self.surname)
            .field("given_name", &self.given_name)
            .field("issuing_country", &self.issuing_country)
            .field(
                "passport_number",
                &self.passport_number.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "national_identification_number",
                &self
                    .national_identification_number
                    .as_ref()
                    .map(|_| "[REDACTED]"),
            )
            .field("passport_type", &self.passport_type)
            .finish()
    }
}

/// FIDO2/WebAuthn passkey data.
///
/// Mirrors Bitwarden's `Fido2Credential` field set for import compatibility
/// (see `crates/baluard-core/src/import/bw_json.rs`). The private key is
/// stored in the cipher envelope (encrypted under the item key) so the same
/// passkey can sign on desktop, mobile, and extension — we are a software
/// authenticator, not a hardware-bound one.
///
/// On BW import `keyValue` carries the private key (base64url PKCS#8, see
/// `bw_json.rs`), decoded into `private_key`, so imported credentials sign
/// like vault-created ones. `private_key_missing` is `true` only when that
/// key is absent or undecodable, leaving the cipher view-only until the user
/// re-registers the passkey with the RP. See `docs/adr/0095-passkey-support.md`.
impl Zeroize for PassportData {
    fn zeroize(&mut self) {
        self.passport_number.zeroize();
        self.national_identification_number.zeroize();
    }
}

impl Drop for PassportData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// Manual Debug: key_value/prf_key/private_key carry private key material.
impl std::fmt::Debug for PasskeyData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasskeyData")
            .field("credential_id", &self.credential_id)
            .field("key_type", &self.key_type)
            .field("key_algorithm", &self.key_algorithm)
            .field("key_curve", &self.key_curve)
            .field("key_value", &"[REDACTED]")
            .field("rp_id", &self.rp_id)
            .field("rp_name", &self.rp_name)
            .field(
                "user_handle",
                &self.user_handle.as_ref().map(|_| "[REDACTED]"),
            )
            .field("user_name", &self.user_name)
            .field("user_display_name", &self.user_display_name)
            .field("counter", &self.counter)
            .field("aaguid", &self.aaguid)
            .field("prf_key", &self.prf_key.as_ref().map(|_| "[REDACTED]"))
            .field(
                "private_key",
                &self.private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("private_key_missing", &self.private_key_missing)
            .field("linked_login_id", &self.linked_login_id)
            .field("creation_date", &self.creation_date)
            .field("name", &self.name)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct PasskeyData {
    /// Opaque credential ID assigned by the authenticator at registration,
    /// base64url-encoded. Min 16 bytes / 100 bits entropy per spec.
    pub credential_id: String,
    /// Always `"public-key"`. Mirrored from BW for symmetry.
    pub key_type: String,
    /// Signing algorithm name. `"ECDSA"` (P-256) or `"EDDSA"` (Ed25519).
    pub key_algorithm: String,
    /// Curve name. `"P-256"` or `"ED25519"`.
    pub key_curve: String,
    /// COSE-encoded public key, base64url. Produced by the authenticator
    /// at registration, verified by the RP on every assertion. BW imports
    /// instead store the original PKCS#8 `keyValue` (private-carrying) for
    /// Bitwarden round trips; the wire projection redacts this field.
    #[serde(default)]
    pub key_value: String,
    /// Relying Party identifier (domain string). Scopes the credential.
    pub rp_id: String,
    /// Friendly name of the RP (e.g. "GitHub"). Optional display only.
    #[serde(default)]
    pub rp_name: Option<String>,
    /// RP-assigned user handle, opaque bytes. Some RPs leave this null.
    #[serde(default)]
    pub user_handle: Option<Vec<u8>>,
    /// Username hint (e.g. `"alex@example.com"`). Display only.
    #[serde(default)]
    pub user_name: Option<String>,
    /// User display name (e.g. `"Alex Müller"`). Display only.
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// Monotonic counter incremented on every assertion. RPs use this to
    /// detect cloned authenticators. The spec requires `counter_new >
    /// counter_stored` (not `+1`), so concurrent assertions from two devices
    /// may reject one of the two. After sync, the stored counter must be
    /// `max(local, remote)` BEFORE the next assertion; the authenticator
    /// always writes `counter + 1` at assertion time.
    #[serde(default)]
    pub counter: u32,
    /// AAGUID of the Baluard platform that produced this credential
    /// (one of: baluard-desktop, baluard-mobile, baluard-extension).
    pub aaguid: Uuid,
    /// PRF (`hmac-secret`) extension key, if the RP requested PRF.
    /// Phase 5 deliverable; always `None` in Phase 0/1.
    #[serde(default)]
    pub prf_key: Option<Vec<u8>>,
    /// Credential's private key, encrypted as part of the cipher envelope
    /// (under the item key). Private COSE key encoded as CBOR for ES256;
    /// `None` when the key is unavailable (see `private_key_missing`).
    #[serde(default)]
    pub private_key: Option<Vec<u8>>,
    /// `true` when no usable private key material is available (e.g. an
    /// import whose `keyValue` is absent or failed to parse). Such ciphers
    /// are view-only until the user re-registers the passkey with the RP.
    /// The desktop UI surfaces a "Re-register" call-to-action.
    #[serde(default)]
    pub private_key_missing: bool,
    /// Optional pointer to a `CipherKind::Login` cipher for the same RP, set
    /// when the user creates the passkey from inside an existing Login detail
    /// view. Allows the UI to surface both entries together (the passkey is
    /// the autofill, the Login is the legacy credential). `None` if the
    /// passkey was created standalone.
    #[serde(default)]
    pub linked_login_id: Option<Uuid>,
    /// Unix timestamp (seconds) when this credential was registered.
    pub creation_date: u64,
    /// Optional display name for this specific passkey credential.
    /// Set by the user (e.g. "YubiKey 5C", "iPhone 15"). When `None`,
    /// the UI shows `rp_name` or `rp_id` as fallback.
    #[serde(default)]
    pub name: Option<String>,
}

impl Zeroize for PasskeyData {
    fn zeroize(&mut self) {
        if let Some(k) = self.prf_key.as_mut() {
            k.zeroize();
        }
        if let Some(k) = self.private_key.as_mut() {
            k.zeroize();
        }
        // BW-imported key_value carries the PKCS#8 private key at rest.
        self.key_value.zeroize();
    }
}

impl Drop for PasskeyData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Type-safe cipher kind. Makes invalid states unrepresentable.
/// Card(LoginData) is a compile error.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
#[serde(rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)]
pub enum CipherKind {
    Login(LoginData),
    SecureNote,
    Card(CardData),
    Identity(IdentityData),
    SshKey(SshKeyData),
    BankAccount(BankAccountData),
    DriversLicense(DriversLicenseData),
    Passport(PassportData),
    SigningKey(SigningKeyData),
}

impl Zeroize for CipherKind {
    fn zeroize(&mut self) {
        match self {
            CipherKind::Login(d) => d.zeroize(),
            CipherKind::SecureNote => {}
            CipherKind::Card(d) => d.zeroize(),
            CipherKind::Identity(d) => d.zeroize(),
            CipherKind::SshKey(d) => d.zeroize(),
            CipherKind::BankAccount(d) => d.zeroize(),
            CipherKind::DriversLicense(d) => d.zeroize(),
            CipherKind::Passport(d) => d.zeroize(),
            CipherKind::SigningKey(d) => d.zeroize(),
        }
    }
}

impl CipherKind {
    /// The cipher type discriminator.
    pub fn cipher_type(&self) -> CipherType {
        match self {
            CipherKind::Login(_) => CipherType::Login,
            CipherKind::SecureNote => CipherType::SecureNote,
            CipherKind::Card(_) => CipherType::Card,
            CipherKind::Identity(_) => CipherType::Identity,
            CipherKind::SshKey(_) => CipherType::SshKey,
            CipherKind::BankAccount(_) => CipherType::BankAccount,
            CipherKind::DriversLicense(_) => CipherType::DriversLicense,
            CipherKind::Passport(_) => CipherType::Passport,
            CipherKind::SigningKey(_) => CipherType::SigningKey,
        }
    }

    /// The same variant with default (empty) data. Sync merge uses it as a
    /// stand-in base when both sides converged on one kind from an older
    /// base type, so the shared conversion merges instead of conflicting.
    pub fn same_variant_default(&self) -> CipherKind {
        match self {
            CipherKind::Login(_) => CipherKind::Login(Default::default()),
            CipherKind::SecureNote => CipherKind::SecureNote,
            CipherKind::Card(_) => CipherKind::Card(Default::default()),
            CipherKind::Identity(_) => CipherKind::Identity(Default::default()),
            CipherKind::SshKey(_) => CipherKind::SshKey(Default::default()),
            CipherKind::BankAccount(_) => CipherKind::BankAccount(Default::default()),
            CipherKind::DriversLicense(_) => CipherKind::DriversLicense(Default::default()),
            CipherKind::Passport(_) => CipherKind::Passport(Default::default()),
            CipherKind::SigningKey(_) => CipherKind::SigningKey(Default::default()),
        }
    }
}

impl Default for CipherKind {
    fn default() -> Self {
        CipherKind::Login(LoginData::default())
    }
}

// ── Cipher Input ──

/// Input for creating or updating a cipher.
// Manual Debug: notes are free-text; members redact their own secrets.
impl std::fmt::Debug for CipherInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherInput")
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("collection_id", &self.collection_id)
            .field("kind", &self.kind)
            .field("favorite", &self.favorite)
            .field("reprompt", &self.reprompt)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("custom_fields", &self.custom_fields)
            .field("created_at", &self.created_at)
            .field("password_history", &self.password_history)
            .field("attachments", &self.attachments)
            .field("archived", &self.archived)
            .field("tags", &self.tags)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct CipherInput {
    pub name: String,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    /// S3-7c / 4.8: create directly inside a collection (member path —
    /// flat creation refuses on granted members). None = flat.
    #[serde(default)]
    pub collection_id: Option<Uuid>,
    #[serde(default)]
    pub kind: CipherKind,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    /// Preserve original creation time on updates. None = set at creation.
    #[serde(default)]
    pub created_at: Option<u64>,
    /// Password history. Populated by update_cipher on password change.
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    /// Existing attachments (preserved across updates).
    #[serde(default)]
    pub attachments: Vec<crate::vault::attachment::AttachmentMeta>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl Zeroize for CipherInput {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.kind.zeroize();
        self.notes.zeroize();
        self.custom_fields.zeroize();
        self.password_history.zeroize();
    }
}

impl Drop for CipherInput {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CipherInput {
    /// Build a `CipherInput` from a decrypted `Cipher`, dropping the
    /// id/epoch/seq/tier/timestamps (those are assigned on write). Used by
    /// Phase 2b field-level conflict merge to feed `merge_ciphers` and by
    /// keep_both's clone-and-re-encrypt path.
    pub fn from_cipher(c: &Cipher) -> Self {
        Self {
            name: c.name.clone(),
            folder_id: c.folder_id,
            collection_id: None,
            kind: c.kind.clone(),
            favorite: c.favorite,
            reprompt: c.reprompt,
            notes: c.notes.clone(),
            custom_fields: c.custom_fields.clone(),
            created_at: Some(c.created_at),
            password_history: c.password_history.clone(),
            attachments: c.attachments.clone(),
            archived: c.archived,
            tags: c.tags.clone(),
        }
    }
}

impl Zeroize for CustomField {
    fn zeroize(&mut self) {
        self.value.zeroize();
    }
}

impl Drop for CustomField {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Custom field on a cipher.
// Manual Debug: values are frequently credentials (Hidden fields), so the
// value is redacted regardless of field_type.
impl std::fmt::Debug for CustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .field("field_type", &self.field_type)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    pub field_type: CustomFieldType,
}

/// Custom field type.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum CustomFieldType {
    Text,
    Hidden,
    Boolean,
    /// Linked field references a built-in field from the cipher.
    /// The value is auto-resolved from the cipher's own data at display time.
    Linked(LinkedFieldType),
}

/// Built-in fields that a linked custom field can reference.
/// Mirrors Bitwarden's linked field IDs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum LinkedFieldType {
    // Login fields
    LoginUsername,
    LoginPassword,
    // Card fields
    CardCardholderName,
    CardNumber,
    CardExpMonth,
    CardExpYear,
    CardCvv,
    // Identity fields
    IdentityTitle,
    IdentityFirstName,
    IdentityMiddleName,
    IdentityLastName,
    IdentityUsername,
    IdentityCompany,
    IdentityEmail,
    IdentityPhone,
    IdentityAddress1,
    IdentityAddress2,
    IdentityAddress3,
    IdentityCity,
    IdentityState,
    IdentityPostalCode,
    IdentityCountry,

    // Bank Account fields
    BankAccountBankName,
    BankAccountNameOnAccount,
    BankAccountAccountType,
    BankAccountAccountNumber,
    BankAccountRoutingNumber,
    BankAccountBranchNumber,
    BankAccountPin,
    BankAccountSwiftCode,
    BankAccountIban,
    BankAccountBankContactPhone,

    // Driver's License fields
    DriversLicenseFirstName,
    DriversLicenseMiddleName,
    DriversLicenseLastName,
    DriversLicenseDateOfBirth,
    DriversLicenseLicenseNumber,
    DriversLicenseIssuingCountry,
    DriversLicenseIssuingState,
    DriversLicenseIssueDate,
    DriversLicenseExpirationDate,
    DriversLicenseIssuingAuthority,
    DriversLicenseLicenseClass,

    // Passport fields
    PassportSurname,
    PassportGivenName,
    PassportDateOfBirth,
    PassportSex,
    PassportBirthPlace,
    PassportNationality,
    PassportIssuingCountry,
    PassportPassportNumber,
    PassportPassportType,
    PassportNationalIdNumber,
    PassportIssuingAuthority,
    PassportIssueDate,
    PassportExpirationDate,
}

/// A single password history entry.
// Manual Debug: the password is a credential.
impl std::fmt::Debug for PasswordHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHistoryEntry")
            .field("password", &"[REDACTED]")
            .field("last_used_date", &self.last_used_date)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct PasswordHistoryEntry {
    pub password: String,
    /// Unix timestamp when this password was last used.
    pub last_used_date: u64,
}

impl Zeroize for PasswordHistoryEntry {
    fn zeroize(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for PasswordHistoryEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Kind of generated value (password or passphrase).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum GeneratorKind {
    #[default]
    Password,
    Passphrase,
}

/// Generation parameters stored per entry for "regenerate with same settings".
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GeneratorParams {
    /// Password: length. Passphrase: word count.
    pub length: u32,
    pub upper: bool,
    pub numbers: bool,
    pub symbols: bool,
    /// Passphrase-specific.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub separator: Option<String>,
}

/// A single generator history entry.
#[derive(Clone, Serialize, Deserialize, PartialEq)]
pub struct GeneratorHistoryEntry {
    pub value: String,
    pub kind: GeneratorKind,
    pub params: GeneratorParams,
    /// Unix timestamp when generated.
    pub created_at: u64,
}

impl std::fmt::Debug for GeneratorHistoryEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratorHistoryEntry")
            .field("value", &"**redacted**")
            .field("kind", &self.kind)
            .field("params", &self.params)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl zeroize::Zeroize for GeneratorHistoryEntry {
    fn zeroize(&mut self) {
        self.value.zeroize();
        if let Some(ref mut sep) = self.params.separator {
            sep.zeroize();
        }
    }
}

impl Drop for GeneratorHistoryEntry {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Backward-compatible cipher data within the encrypted envelope.
///
/// Handles two formats:
/// - **Old (pre-Phase-1)**: flat fields (`username`, `password`, `uris`, etc.)
///   with no `kind` field. Deserialized as Login.
/// - **New**: `kind: CipherKind` with type-specific data.
// Manual Debug: flat + kind fields carry credentials; members redact theirs.
impl std::fmt::Debug for CipherEnvelopeData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipherEnvelopeData")
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("kind", &self.kind)
            .field("favorite", &self.favorite)
            .field("reprompt", &self.reprompt)
            .field("notes", &self.notes.as_ref().map(|_| "[REDACTED]"))
            .field("totp_uri", &self.totp_uri.as_ref().map(|_| "[REDACTED]"))
            .field("custom_fields", &self.custom_fields)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("uris", &self.uris)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("password_history", &self.password_history)
            .field("attachments", &self.attachments)
            .field("archived", &self.archived)
            .field("tags", &self.tags)
            .field("schema", &self.schema)
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CipherEnvelopeData {
    pub name: String,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    #[serde(default)]
    pub kind: CipherKind,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub totp_uri: Option<String>,
    #[serde(default)]
    pub custom_fields: Vec<CustomField>,
    // Old flat fields (used only during migration deserialization)
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub uris: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default)]
    pub attachments: Vec<crate::vault::attachment::AttachmentMeta>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Item schema version this build wrote. Forward-compatibility gate:
    /// a build that reads a schema newer than its own
    /// [`ITEM_SCHEMA_VERSION`] must refuse to re-encrypt the item (read-only
    /// display is fine), or the typed decrypt-edit-encrypt cycle silently
    /// strips fields added by the newer build.
    #[serde(default)]
    pub schema: u32,
}

/// Item schema version understood (and written) by this build.
pub const ITEM_SCHEMA_VERSION: u32 = 1;

impl Zeroize for CipherEnvelopeData {
    fn zeroize(&mut self) {
        self.name.zeroize();
        self.kind.zeroize();
        self.notes.zeroize();
        self.totp_uri.zeroize();
        self.custom_fields.zeroize();
        self.username.zeroize();
        self.password.zeroize();
        self.uris.zeroize();
        self.password_history.zeroize();
    }
}

impl Drop for CipherEnvelopeData {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl CipherEnvelopeData {
    /// Migrate from flat format to typed CipherKind after deserialization.
    /// If `kind` is the default (Login with empty data) but flat fields are
    /// present, populate LoginData from the flat fields.
    pub fn migrate(mut self) -> Self {
        // Only migrate if kind is the default (empty Login) AND flat fields exist
        match &self.kind {
            CipherKind::Login(data)
                if data.username.is_none()
                    && data.password.is_none()
                    && data.uris.is_empty()
                    && data.totp_uri.is_none()
                    && (self.username.is_some()
                        || self.password.is_some()
                        || !self.uris.is_empty()
                        || self.totp_uri.is_some()) =>
            {
                self.kind = CipherKind::Login(LoginData {
                    username: self.username.take(),
                    password: self.password.take(),
                    uris: std::mem::take(&mut self.uris)
                        .into_iter()
                        .map(LoginUri::new)
                        .collect(),
                    totp_uri: self.totp_uri.take(),
                    autofill_on_page_load: false,
                    password_revision_date: None,
                    fido2_credentials: None,
                    favicon: None,
                });
            }
            _ => {
                // kind is already set to non-default or Login with data;
                // nothing to migrate.
            }
        }
        self
    }

    /// Create from a CipherInput, extracting flat login fields for backward compat.
    pub fn from_input(input: &CipherInput) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let created_at = input.created_at.unwrap_or(now);

        // Extract login-specific flat fields for backward compat serialization
        let (username, password, uris, totp_uri) = match &input.kind {
            CipherKind::Login(data) => (
                data.username.clone(),
                data.password.clone(),
                data.uris.iter().map(|u| u.uri.clone()).collect(),
                data.totp_uri.clone(),
            ),
            _ => (None, None, Vec::new(), None),
        };

        Self {
            name: input.name.clone(),
            folder_id: input.folder_id,
            kind: input.kind.clone(),
            favorite: input.favorite,
            reprompt: input.reprompt,
            notes: input.notes.clone(),
            totp_uri,
            custom_fields: input.custom_fields.clone(),
            username,
            password,
            uris,
            schema: ITEM_SCHEMA_VERSION,
            created_at,
            updated_at: now,
            password_history: input.password_history.clone(),
            attachments: input.attachments.clone(),
            archived: input.archived,
            tags: input.tags.clone(),
        }
    }
}

/// Decrypted cipher data.
#[derive(Clone, Serialize, Deserialize)]
pub struct Cipher {
    pub id: CipherId,
    pub name: String,
    pub folder_id: Option<Uuid>,
    pub kind: CipherKind,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    pub notes: Option<String>,
    pub custom_fields: Vec<CustomField>,
    pub key_epoch: u64,
    pub update_seq: u64,
    pub tier: Tier,
    pub created_at: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub password_history: Vec<PasswordHistoryEntry>,
    #[serde(default)]
    pub attachments: Vec<crate::vault::attachment::AttachmentMeta>,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cipher")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("folder_id", &self.folder_id)
            .field("kind", &self.kind)
            .field("favorite", &self.favorite)
            .field("reprompt", &self.reprompt)
            .field("notes", &self.notes.as_ref().map(|_| "**redacted**"))
            .field("custom_fields", &self.custom_fields)
            .field("key_epoch", &self.key_epoch)
            .field("update_seq", &self.update_seq)
            .field("tier", &self.tier)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("password_history", &self.password_history)
            .field("attachments", &self.attachments)
            .field("archived", &self.archived)
            .field("tags", &self.tags)
            .finish()
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.name.zeroize();
        self.notes.zeroize();
        // kind payloads, custom fields, and password history wipe
        // through their own Drop impls.
    }
}

/// Cipher metadata (for listing without decryption).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CipherMeta {
    pub id: CipherId,
    pub name: String,
    pub folder_id: Option<Uuid>,
    pub cipher_type: CipherType,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub reprompt: bool,
    pub username: Option<String>,
    pub tier: Tier,
    pub key_epoch: u64,
    pub update_seq: u64,
    pub updated_at: u64,
    #[serde(default)]
    pub archived: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    /// S3-7c / 4.8: the collection this entry lives in (path-derived at
    /// list time). None = personal-flat surface.
    #[serde(default)]
    pub collection_id: Option<Uuid>,
    /// Signing keys: earliest expiry across the chain, for the read-time
    /// badge. Populated at index build from the decrypted kind.
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Resolve a linked field's value from a cipher's data.
pub fn resolve_linked_field(cipher: &Cipher, field: &LinkedFieldType) -> Option<String> {
    match (&cipher.kind, field) {
        // Login fields
        (CipherKind::Login(data), LinkedFieldType::LoginUsername) => data.username.clone(),
        (CipherKind::Login(data), LinkedFieldType::LoginPassword) => data.password.clone(),

        // Card fields
        (CipherKind::Card(data), LinkedFieldType::CardCardholderName) => {
            data.cardholder_name.clone()
        }
        (CipherKind::Card(data), LinkedFieldType::CardNumber) => data.number.clone(),
        (CipherKind::Card(data), LinkedFieldType::CardExpMonth) => data.exp_month.clone(),
        (CipherKind::Card(data), LinkedFieldType::CardExpYear) => data.exp_year.clone(),
        (CipherKind::Card(data), LinkedFieldType::CardCvv) => data.code.clone(),

        // Identity fields
        (CipherKind::Identity(data), LinkedFieldType::IdentityTitle) => data.title.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityFirstName) => data.first_name.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityMiddleName) => {
            data.middle_name.clone()
        }
        (CipherKind::Identity(data), LinkedFieldType::IdentityLastName) => data.last_name.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityUsername) => data.username.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityCompany) => data.company.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityEmail) => data.email.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityPhone) => data.phone.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityAddress1) => data.address1.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityAddress2) => data.address2.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityAddress3) => data.address3.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityCity) => data.city.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityState) => data.state.clone(),
        (CipherKind::Identity(data), LinkedFieldType::IdentityPostalCode) => {
            data.postal_code.clone()
        }
        (CipherKind::Identity(data), LinkedFieldType::IdentityCountry) => data.country.clone(),

        // Bank Account fields
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountBankName) => {
            data.bank_name.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountNameOnAccount) => {
            data.name_on_account.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountAccountType) => {
            data.account_type.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountAccountNumber) => {
            data.account_number.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountRoutingNumber) => {
            data.routing_number.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountBranchNumber) => {
            data.branch_number.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountPin) => data.pin.clone(),
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountSwiftCode) => {
            data.swift_code.clone()
        }
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountIban) => data.iban.clone(),
        (CipherKind::BankAccount(data), LinkedFieldType::BankAccountBankContactPhone) => {
            data.bank_contact_phone.clone()
        }

        // Driver's License fields
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseFirstName) => {
            data.first_name.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseMiddleName) => {
            data.middle_name.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseLastName) => {
            data.last_name.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseDateOfBirth) => {
            data.date_of_birth.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseLicenseNumber) => {
            data.license_number.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseIssuingCountry) => {
            data.issuing_country.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseIssuingState) => {
            data.issuing_state.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseIssueDate) => {
            data.issue_date.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseExpirationDate) => {
            data.expiration_date.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseIssuingAuthority) => {
            data.issuing_authority.clone()
        }
        (CipherKind::DriversLicense(data), LinkedFieldType::DriversLicenseLicenseClass) => {
            data.license_class.clone()
        }

        // Passport fields
        (CipherKind::Passport(data), LinkedFieldType::PassportSurname) => data.surname.clone(),
        (CipherKind::Passport(data), LinkedFieldType::PassportGivenName) => data.given_name.clone(),
        (CipherKind::Passport(data), LinkedFieldType::PassportDateOfBirth) => {
            data.date_of_birth.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportSex) => data.sex.clone(),
        (CipherKind::Passport(data), LinkedFieldType::PassportBirthPlace) => {
            data.birth_place.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportNationality) => {
            data.nationality.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportIssuingCountry) => {
            data.issuing_country.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportPassportNumber) => {
            data.passport_number.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportPassportType) => {
            data.passport_type.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportNationalIdNumber) => {
            data.national_identification_number.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportIssuingAuthority) => {
            data.issuing_authority.clone()
        }
        (CipherKind::Passport(data), LinkedFieldType::PassportIssueDate) => data.issue_date.clone(),
        (CipherKind::Passport(data), LinkedFieldType::PassportExpirationDate) => {
            data.expiration_date.clone()
        }

        // Type mismatch: field doesn't match cipher kind
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BL0011: Debug output must never carry credential plaintext.
    #[test]
    fn login_data_debug_redacts_secrets() {
        let mut login = LoginData::default();
        login.username = Some("user@example.com".into());
        login.password = Some("hunter2-secret-pw".into());
        login.totp_uri = Some("otpauth://totp/x?secret=TOPSEED123".into());
        let dbg = format!("{login:?}");
        assert!(!dbg.contains("hunter2-secret-pw"), "{dbg}");
        assert!(!dbg.contains("TOPSEED123"), "{dbg}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
    }

    #[test]
    fn cipher_input_debug_redacts_notes_and_history() {
        let mut inner = LoginData::default();
        inner.password = Some("inner-pw-77".into());
        let input = {
            let mut ci = CipherInput::default();
            ci.name = "Bank".into();
            ci.notes = Some("recovery-codes-in-notes".into());
            ci.kind = CipherKind::Login(inner);
            ci.custom_fields = vec![CustomField {
                name: "pin".into(),
                value: "992233".into(),
                field_type: CustomFieldType::Hidden,
            }];
            ci
        };
        let dbg = format!("{input:?}");
        assert!(!dbg.contains("recovery-codes-in-notes"), "{dbg}");
        assert!(!dbg.contains("inner-pw-77"), "{dbg}");
        assert!(!dbg.contains("992233"), "{dbg}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
    }

    #[test]
    fn cipher_envelope_data_debug_redacts_secrets() {
        let env: CipherEnvelopeData = serde_json::from_str(
            r#"{"name":"Mail","created_at":1,"updated_at":2,"notes":"envelope-notes-secret",
                "totp_uri":"otpauth://totp/y?secret=ENVSEED9"}"#,
        )
        .expect("envelope parse");
        let dbg = format!("{env:?}");
        assert!(!dbg.contains("envelope-notes-secret"), "{dbg}");
        assert!(!dbg.contains("ENVSEED9"), "{dbg}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
    }

    #[test]
    fn password_history_debug_redacts_passwords() {
        let entry = PasswordHistoryEntry {
            password: "old-pw-555".into(),
            last_used_date: 42,
        };
        let dbg = format!("{entry:?}");
        assert!(!dbg.contains("old-pw-555"), "{dbg}");
        assert!(dbg.contains("REDACTED"), "{dbg}");
    }

    #[test]
    fn custom_field_debug_redacts_value() {
        let cf = CustomField {
            name: "visible-name".into(),
            value: "cf-value-81".into(),
            field_type: CustomFieldType::Text,
        };
        let dbg = format!("{cf:?}");
        assert!(!dbg.contains("cf-value-81"), "{dbg}");
        assert!(dbg.contains("visible-name"), "{dbg}");
    }

    /// Regression guard for the wipe-on-drop convention: every struct
    /// carrying password-class strings must implement Drop so its
    /// plaintext is zeroized before the allocator reuses the memory.
    /// Adding a field to these types does not restore the wipe; removing
    /// an `impl Drop` trips this test.
    #[test]
    fn password_class_payloads_wipe_on_drop() {
        // The Drop bound is the point: removing any impl Drop below fails
        // this compile-time pin.
        #[allow(drop_bounds)]
        fn asserts_wipe<T: std::ops::Drop>() {}
        asserts_wipe::<LoginData>();
        asserts_wipe::<CardData>();
        asserts_wipe::<IdentityData>();
        asserts_wipe::<SshKeyData>();
        asserts_wipe::<BankAccountData>();
        asserts_wipe::<DriversLicenseData>();
        asserts_wipe::<PassportData>();
        asserts_wipe::<SigningKeyData>();
        asserts_wipe::<PasskeyData>();
        asserts_wipe::<CustomField>();
        asserts_wipe::<PasswordHistoryEntry>();
        asserts_wipe::<Cipher>();
    }

    #[test]
    fn cipher_type_default_is_login() {
        assert_eq!(CipherType::default(), CipherType::Login);
    }

    #[test]
    fn signing_key_round_trips_with_signingkey_tag() {
        let kind = CipherKind::SigningKey(SigningKeyData {
            private_key: Some("-----BEGIN PRIVATE KEY-----".into()),
            passphrase: Some("key-pass".into()),
            public_key: Some("ssh-ed25519 AAAA".into()),
            certificates: vec!["-----BEGIN CERTIFICATE-----".into()],
            key_format: KeyFormat::Pem,
            expires_at: Some(1900000000),
            issuer: Some("CN=Test CA".into()),
            subject: Some("CN=leaf.example".into()),
            fingerprint: Some("aa:bb".into()),
        });
        let json = serde_json::to_string(&kind).unwrap();
        assert!(
            json.contains("\"type\":\"signingKey\""),
            "serde tag must be signingKey: {json}"
        );
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back.cipher_type(), CipherType::SigningKey);
        match back {
            CipherKind::SigningKey(data) => {
                assert_eq!(data.passphrase.as_deref(), Some("key-pass"));
                assert_eq!(data.certificates.len(), 1);
                assert_eq!(data.expires_at, Some(1900000000));
                assert_eq!(data.key_format, KeyFormat::Pem);
            }
            _ => panic!("expected SigningKey"),
        }
        // A zero value defaults to PEM so old clients writing the field
        // absent still parse.
        let bare: CipherKind = serde_json::from_str(r#"{"type":"signingKey","data":{}}"#).unwrap();
        match bare {
            CipherKind::SigningKey(data) => assert_eq!(data.key_format, KeyFormat::Pem),
            _ => panic!("expected bare SigningKey"),
        }
    }

    #[test]
    fn cipher_kind_default_is_login() {
        assert!(matches!(CipherKind::default(), CipherKind::Login(_)));
    }

    #[test]
    fn each_cipher_type_serializes_deserializes() {
        // Login
        let login = CipherKind::Login(LoginData {
            username: Some("user@test.com".into()),
            password: Some("s3cret".into()),
            uris: vec![LoginUri::new("https://example.com".into())],
            totp_uri: None,
            autofill_on_page_load: true,
            password_revision_date: Some(1234567890),
            fido2_credentials: None,
            favicon: None,
        });
        let json = serde_json::to_string(&login).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        assert_eq!(login.cipher_type(), back.cipher_type());
        match back {
            CipherKind::Login(data) => {
                assert_eq!(data.username.as_deref(), Some("user@test.com"));
                assert_eq!(data.password.as_deref(), Some("s3cret"));
                assert_eq!(data.uris.len(), 1);
                assert_eq!(data.uris[0].uri, "https://example.com");
                assert_eq!(data.uris[0].match_strategy, UriMatchStrategy::Domain);
                assert!(data.autofill_on_page_load);
                assert_eq!(data.password_revision_date, Some(1234567890));
            }
            _ => panic!("expected Login"),
        }

        // SecureNote
        let note = CipherKind::SecureNote;
        let json = serde_json::to_string(&note).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        assert_eq!(back.cipher_type(), CipherType::SecureNote);

        // Card
        let card = CipherKind::Card(CardData {
            cardholder_name: Some("John Doe".into()),
            brand: Some("Visa".into()),
            number: Some("4111111111111111".into()),
            exp_month: Some("12".into()),
            exp_year: Some("2026".into()),
            code: Some("123".into()),
        });
        let json = serde_json::to_string(&card).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Card(data) => {
                assert_eq!(data.cardholder_name.as_deref(), Some("John Doe"));
                assert_eq!(data.brand.as_deref(), Some("Visa"));
                assert_eq!(data.number.as_deref(), Some("4111111111111111"));
                assert_eq!(data.exp_month.as_deref(), Some("12"));
                assert_eq!(data.exp_year.as_deref(), Some("2026"));
                assert_eq!(data.code.as_deref(), Some("123"));
            }
            _ => panic!("expected Card"),
        }

        // Identity
        let identity = CipherKind::Identity(IdentityData {
            title: Some("Mr".into()),
            first_name: Some("John".into()),
            middle_name: None,
            last_name: Some("Doe".into()),
            username: Some("jdoe".into()),
            company: Some("Acme".into()),
            email: Some("john@acme.com".into()),
            phone: Some("555-1234".into()),
            address1: Some("123 Main St".into()),
            address2: None,
            address3: None,
            city: Some("Springfield".into()),
            state: Some("IL".into()),
            postal_code: Some("62701".into()),
            country: Some("US".into()),
            ssn: Some("123-45-6789".into()),
            passport_number: None,
            license_number: None,
        });
        let json = serde_json::to_string(&identity).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Identity(data) => {
                assert_eq!(data.first_name.as_deref(), Some("John"));
                assert_eq!(data.last_name.as_deref(), Some("Doe"));
                assert_eq!(data.address1.as_deref(), Some("123 Main St"));
                assert_eq!(data.address2, None);
                assert_eq!(data.address3, None);
            }
            _ => panic!("expected Identity"),
        }

        // SSH Key
        let ssh = CipherKind::SshKey(SshKeyData {
            private_key: Some("-----BEGIN PRIVATE KEY-----".into()),
            public_key: Some("ssh-rsa AAAA".into()),
            key_fingerprint: Some("SHA256:abc123".into()),
            serve_via_agent: false,
        });
        let json = serde_json::to_string(&ssh).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::SshKey(data) => {
                assert_eq!(data.public_key.as_deref(), Some("ssh-rsa AAAA"));
                assert_eq!(data.key_fingerprint.as_deref(), Some("SHA256:abc123"));
            }
            _ => panic!("expected SshKey"),
        }

        // Bank Account
        let bank = CipherKind::BankAccount(BankAccountData {
            bank_name: Some("Chase".into()),
            account_number: Some("123456789".into()),
            routing_number: Some("987654321".into()),
            name_on_account: Default::default(),
            account_type: Default::default(),
            branch_number: Default::default(),
            pin: Default::default(),
            swift_code: Default::default(),
            iban: Default::default(),
            bank_contact_phone: Default::default(),
        });
        let json = serde_json::to_string(&bank).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::BankAccount(data) => {
                assert_eq!(data.bank_name.as_deref(), Some("Chase"));
                assert_eq!(data.account_number.as_deref(), Some("123456789"));
                assert_eq!(data.routing_number.as_deref(), Some("987654321"));
            }
            _ => panic!("expected BankAccount"),
        }

        // Driver's License
        let dl = CipherKind::DriversLicense(DriversLicenseData {
            first_name: Some("Jane".into()),
            license_number: Some("D55555".into()),
            middle_name: Default::default(),
            last_name: Default::default(),
            date_of_birth: Default::default(),
            issuing_country: Default::default(),
            issuing_state: Default::default(),
            issue_date: Default::default(),
            expiration_date: Default::default(),
            issuing_authority: Default::default(),
            license_class: Default::default(),
        });
        let json = serde_json::to_string(&dl).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::DriversLicense(data) => {
                assert_eq!(data.first_name.as_deref(), Some("Jane"));
                assert_eq!(data.license_number.as_deref(), Some("D55555"));
            }
            _ => panic!("expected DriversLicense"),
        }

        // Passport
        let passport = CipherKind::Passport(PassportData {
            surname: Some("Smith".into()),
            passport_number: Some("P12345".into()),
            given_name: Default::default(),
            date_of_birth: Default::default(),
            sex: Default::default(),
            birth_place: Default::default(),
            nationality: Default::default(),
            issuing_country: Default::default(),
            passport_type: Default::default(),
            national_identification_number: Default::default(),
            issuing_authority: Default::default(),
            issue_date: Default::default(),
            expiration_date: Default::default(),
        });
        let json = serde_json::to_string(&passport).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Passport(data) => {
                assert_eq!(data.surname.as_deref(), Some("Smith"));
                assert_eq!(data.passport_number.as_deref(), Some("P12345"));
            }
            _ => panic!("expected Passport"),
        }
    }

    #[test]
    fn login_data_with_fido2_credentials_round_trips() {
        let pk = PasskeyData {
            credential_id: "ufJWp8YGlibm1Kd9XQBWN1WAw2jy5In2Xhon9HAqcXE".into(),
            key_type: "public-key".into(),
            key_algorithm: "ECDSA".into(),
            key_curve: "P-256".into(),
            key_value: "AQCAgIA".into(),
            rp_id: "github.com".into(),
            rp_name: Some("GitHub".into()),
            user_handle: Some(vec![1, 2, 3, 4]),
            user_name: Some("alex@example.com".into()),
            user_display_name: Some("Alex".into()),
            counter: 0,
            aaguid: Uuid::nil(),
            prf_key: None,
            private_key: Some(vec![0u8; 32]),
            private_key_missing: false,
            linked_login_id: None,
            creation_date: 1718000000,
            name: None,
        };
        let login = CipherKind::Login(LoginData {
            username: Some("alex@example.com".into()),
            password: Some("s3cret".into()),
            uris: vec![LoginUri {
                uri: "https://github.com".into(),
                match_strategy: UriMatchStrategy::Domain,
            }],
            totp_uri: None,
            autofill_on_page_load: false,
            password_revision_date: None,
            fido2_credentials: Some(vec![pk]),
            favicon: None,
        });
        let json = serde_json::to_string(&login).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Login(data) => {
                assert_eq!(data.username.as_deref(), Some("alex@example.com"));
                let fido2 = data.fido2_credentials.as_ref().unwrap();
                assert_eq!(fido2.len(), 1);
                assert_eq!(fido2[0].rp_id, "github.com");
                assert_eq!(fido2[0].user_name.as_deref(), Some("alex@example.com"));
            }
            _ => panic!("expected Login"),
        }
    }

    #[test]
    fn login_data_without_fido2_omits_field() {
        let login = CipherKind::Login(LoginData::default());
        let json = serde_json::to_string(&login).unwrap();
        assert!(!json.contains("fido2_credentials"));
    }

    #[test]
    fn migration_old_flat_format_to_login() {
        // Simulate old pre-Phase-1 cipher data (flat fields, no "kind")
        let old_json = r#"{
            "name": "GitHub",
            "username": "user@example.com",
            "password": "s3cret!",
            "uris": ["https://github.com", "https://api.github.com"],
            "notes": "My GitHub account",
            "totp_uri": "otpauth://totp/test",
            "custom_fields": [],
            "created_at": 1000000,
            "updated_at": 2000000
        }"#;

        let env_data: CipherEnvelopeData = serde_json::from_str(old_json).unwrap();
        let migrated = env_data.migrate();

        assert_eq!(migrated.name, "GitHub");
        match &migrated.kind {
            CipherKind::Login(data) => {
                assert_eq!(data.username.as_deref(), Some("user@example.com"));
                assert_eq!(data.password.as_deref(), Some("s3cret!"));
                assert_eq!(data.uris.len(), 2);
                assert_eq!(data.uris[0].uri, "https://github.com");
                assert_eq!(data.uris[0].match_strategy, UriMatchStrategy::Domain);
                assert_eq!(data.uris[1].uri, "https://api.github.com");
                assert_eq!(data.uris[1].match_strategy, UriMatchStrategy::Domain);
                assert_eq!(data.totp_uri.as_deref(), Some("otpauth://totp/test"));
            }
            _ => panic!("expected Login kind after migration"),
        }
        assert_eq!(migrated.notes.as_deref(), Some("My GitHub account"));
        assert_eq!(migrated.created_at, 1000000);
    }

    #[test]
    fn migration_no_op_when_kind_already_set() {
        // New format with kind already set should not be overwritten
        let new_json = r#"{
            "name": "My Card",
            "kind": {"type": "card", "data": {"brand": "Visa", "number": "4111111111111111"}},
            "notes": null,
            "totp_uri": null,
            "custom_fields": [],
            "username": null,
            "password": null,
            "uris": [],
            "created_at": 1000000,
            "updated_at": 2000000
        }"#;

        let env_data: CipherEnvelopeData = serde_json::from_str(new_json).unwrap();
        let migrated = env_data.migrate();

        assert_eq!(migrated.name, "My Card");
        match &migrated.kind {
            CipherKind::Card(data) => {
                assert_eq!(data.brand.as_deref(), Some("Visa"));
            }
            _ => panic!("expected Card kind"),
        }
        // Flat fields should remain as-is (not migrated into LoginData)
        assert!(migrated.username.is_none());
    }

    #[test]
    fn cipher_input_default_is_login() {
        let input = {
            let mut ci = CipherInput::default();
            ci.name = "test".into();
            ci
        };
        // Verify default kind is Login
        assert!(matches!(input.kind, CipherKind::Login(_)));
    }

    #[test]
    fn migration_only_totp_uri() {
        // Old cipher with ONLY totp_uri set (no username/password/uris)
        let old_json = r#"{
            "name": "GitHub",
            "username": null,
            "password": null,
            "uris": [],
            "totp_uri": "otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP",
            "notes": null,
            "custom_fields": [],
            "created_at": 1000000,
            "updated_at": 2000000
        }"#;

        let env_data: CipherEnvelopeData = serde_json::from_str(old_json).unwrap();
        let migrated = env_data.migrate();

        match &migrated.kind {
            CipherKind::Login(data) => {
                assert_eq!(
                    data.totp_uri.as_deref(),
                    Some("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP")
                );
                assert!(data.username.is_none());
                assert!(data.password.is_none());
                assert!(data.uris.is_empty());
            }
            _ => panic!("expected Login kind after migration"),
        }
    }

    #[test]
    fn multi_uri_order_preserved() {
        // 3 URIs in specific order
        let uris = vec![
            LoginUri::new("https://github.com".into()),
            LoginUri {
                uri: "https://api.github.com".into(),
                match_strategy: UriMatchStrategy::Host,
            },
            LoginUri::new("https://gist.github.com".into()),
        ];
        let login = CipherKind::Login(LoginData {
            uris: uris.clone(),
            username: Default::default(),
            password: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            favicon: Default::default(),
            fido2_credentials: Default::default(),
        });
        let json = serde_json::to_string(&login).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Login(data) => {
                assert_eq!(data.uris.len(), 3);
                assert_eq!(data.uris[0].uri, "https://github.com");
                assert_eq!(data.uris[1].uri, "https://api.github.com");
                assert_eq!(data.uris[1].match_strategy, UriMatchStrategy::Host);
                assert_eq!(data.uris[2].uri, "https://gist.github.com");
            }
            _ => panic!("expected Login"),
        }
    }

    #[test]
    fn match_strategy_round_trip() {
        let login = CipherKind::Login(LoginData {
            uris: vec![LoginUri {
                uri: "https://example.com".into(),
                match_strategy: UriMatchStrategy::Exact,
            }],
            username: Default::default(),
            password: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            favicon: Default::default(),
            fido2_credentials: Default::default(),
        });
        let json = serde_json::to_string(&login).unwrap();
        let back: CipherKind = serde_json::from_str(&json).unwrap();
        match back {
            CipherKind::Login(data) => {
                assert_eq!(data.uris[0].match_strategy, UriMatchStrategy::Exact);
            }
            _ => panic!("expected Login"),
        }
    }

    #[test]
    fn favicon_round_trip_and_backward_compat() {
        // A Login with a persisted favicon survives serialization.
        let with_fav = CipherKind::Login(LoginData {
            favicon: Some(FaviconData {
                data: "base64-bytes".into(),
                mime: "image/png".into(),
            }),
            username: Default::default(),
            password: Default::default(),
            uris: Default::default(),
            totp_uri: Default::default(),
            autofill_on_page_load: Default::default(),
            password_revision_date: Default::default(),
            fido2_credentials: Default::default(),
        });
        let json = serde_json::to_string(&with_fav).unwrap();
        // skip_serializing_if ensures favicon is omitted when absent.
        assert!(json.contains("favicon"));
        match serde_json::from_str::<CipherKind>(&json).unwrap() {
            CipherKind::Login(d) => {
                let fav = d.favicon.as_ref().expect("favicon should be present");
                assert_eq!(fav.data, "base64-bytes");
                assert_eq!(fav.mime, "image/png");
            }
            _ => panic!("expected Login"),
        }

        // Backward compat: an old envelope WITHOUT the favicon field still
        // deserializes (None), and a Default LoginData omits the key entirely.
        let without = CipherKind::Login(LoginData::default());
        let j2 = serde_json::to_string(&without).unwrap();
        assert!(!j2.contains("favicon"), "absent favicon must not serialize");
        match serde_json::from_str::<CipherKind>(&j2).unwrap() {
            CipherKind::Login(d) => assert!(d.favicon.is_none()),
            _ => panic!("expected Login"),
        }
    }

    #[test]
    fn migration_flat_uris_to_login_uri() {
        let old_json = r#"{
            "name": "Test",
            "uris": ["a.com", "b.com"],
            "notes": null,
            "custom_fields": [],
            "created_at": 1,
            "updated_at": 2
        }"#;
        let env: CipherEnvelopeData = serde_json::from_str(old_json).unwrap();
        let migrated = env.migrate();
        match &migrated.kind {
            CipherKind::Login(data) => {
                assert_eq!(data.uris.len(), 2);
                assert_eq!(data.uris[0].uri, "a.com");
                assert_eq!(data.uris[0].match_strategy, UriMatchStrategy::Domain);
                assert_eq!(data.uris[1].uri, "b.com");
                assert_eq!(data.uris[1].match_strategy, UriMatchStrategy::Domain);
            }
            _ => panic!("expected Login"),
        }
    }

    #[test]
    fn uri_match_strategy_typo_is_hard_error() {
        let json = r#"{"default_uri_match": "exakt"}"#;
        let result: Result<serde_json::Value, _> = serde_json::from_str(json);
        // The string itself parses as JSON, but from_str_strict should fail
        let val = result.unwrap();
        let s = val["default_uri_match"].as_str().unwrap();
        assert!(UriMatchStrategy::from_str_strict(s).is_err());
    }

    #[test]
    fn uri_match_strategy_all_variants_round_trip() {
        let strategies = vec![
            UriMatchStrategy::Domain,
            UriMatchStrategy::Host,
            UriMatchStrategy::StartsWith,
            UriMatchStrategy::Exact,
            UriMatchStrategy::Regex,
            UriMatchStrategy::Never,
        ];
        for strategy in strategies {
            let uri = LoginUri {
                uri: "https://test.com".into(),
                match_strategy: strategy,
            };
            let json = serde_json::to_string(&uri).unwrap();
            let back: LoginUri = serde_json::from_str(&json).unwrap();
            assert_eq!(back.match_strategy, strategy);
        }
    }

    fn make_cipher(kind: CipherKind) -> Cipher {
        Cipher {
            id: Uuid::new_v4(),
            name: "Test".into(),
            folder_id: None,
            kind,
            favorite: false,
            reprompt: false,
            notes: None,
            custom_fields: vec![],
            key_epoch: 1,
            update_seq: 1,
            tier: Tier::Xs,
            created_at: 0,
            updated_at: 0,
            password_history: vec![],
            attachments: vec![],
            archived: false,
            tags: vec![],
        }
    }

    #[test]
    fn resolve_linked_field_bank_account() {
        let cipher = make_cipher(CipherKind::BankAccount(BankAccountData {
            bank_name: Some("Chase".into()),
            account_number: Some("123456789".into()),
            pin: Some("9999".into()),
            name_on_account: Default::default(),
            account_type: Default::default(),
            routing_number: Default::default(),
            branch_number: Default::default(),
            swift_code: Default::default(),
            iban: Default::default(),
            bank_contact_phone: Default::default(),
        }));
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::BankAccountBankName),
            Some("Chase".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::BankAccountAccountNumber),
            Some("123456789".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::BankAccountPin),
            Some("9999".into())
        );
        // Empty field returns None
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::BankAccountIban),
            None
        );
        // Cross-type mismatch returns None
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::LoginUsername),
            None
        );
    }

    #[test]
    fn resolve_linked_field_drivers_license() {
        let cipher = make_cipher(CipherKind::DriversLicense(DriversLicenseData {
            first_name: Some("Jane".into()),
            license_number: Some("D55555".into()),
            issuing_state: Some("CA".into()),
            middle_name: Default::default(),
            last_name: Default::default(),
            date_of_birth: Default::default(),
            issuing_country: Default::default(),
            issue_date: Default::default(),
            expiration_date: Default::default(),
            issuing_authority: Default::default(),
            license_class: Default::default(),
        }));
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::DriversLicenseFirstName),
            Some("Jane".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::DriversLicenseLicenseNumber),
            Some("D55555".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::DriversLicenseIssuingState),
            Some("CA".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::DriversLicenseDateOfBirth),
            None
        );
    }

    #[test]
    fn resolve_linked_field_passport() {
        let cipher = make_cipher(CipherKind::Passport(PassportData {
            surname: Some("Smith".into()),
            passport_number: Some("P12345".into()),
            nationality: Some("US".into()),
            given_name: Default::default(),
            date_of_birth: Default::default(),
            sex: Default::default(),
            birth_place: Default::default(),
            issuing_country: Default::default(),
            passport_type: Default::default(),
            national_identification_number: Default::default(),
            issuing_authority: Default::default(),
            issue_date: Default::default(),
            expiration_date: Default::default(),
        }));
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::PassportSurname),
            Some("Smith".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::PassportPassportNumber),
            Some("P12345".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::PassportNationality),
            Some("US".into())
        );
        assert_eq!(
            resolve_linked_field(&cipher, &LinkedFieldType::PassportSex),
            None
        );
    }

    // ── Autofill URI matching (Phase 6) ──────────────────────────

    use UriMatchStrategy as M;

    #[test]
    fn never_never_matches() {
        assert!(!M::Never.matches("https://x.com", "https://x.com"));
        assert!(!M::Never.matches("androidapp://com.x", "androidapp://com.x"));
    }

    #[test]
    fn domain_strategy_matches_registrable_domain() {
        assert!(M::Domain.matches("https://github.com", "https://gist.github.com/foo"));
        assert!(M::Domain.matches("https://www.GitHub.com", "https://api.github.com"));
        assert!(!M::Domain.matches("https://github.com", "https://github.evil.dev"));
        // co.uk: suffix handling, not naive last-two-labels
        assert!(M::Domain.matches("https://bbc.co.uk", "https://news.bbc.co.uk/sport"));
        // same registrable domain, different subdomains: matches (correct)
        assert!(M::Domain.matches("https://a.bbc.co.uk", "https://news.bbc.co.uk"));
        // suffix-lookalike: registrable evil.com, never matches bbc.co.uk
        assert!(!M::Domain.matches("https://bbc.co.uk", "https://bbc.co.uk.evil.com"));
    }

    #[test]
    fn domain_strategy_custom_equivalent_groups() {
        // User-defined groups (Bitwarden equivalent-domains parity):
        // portal.mybank.org <-> mybank.com declared equivalent.
        let groups: Vec<Vec<String>> = vec![vec!["portal.mybank.org".into(), "mybank.com".into()]];
        assert!(M::Domain.matches_with(
            "https://portal.mybank.org",
            "https://mybank.com/login",
            &groups
        ));
        // Entries fold to their registrable domain: a group entry subdomain
        // covers the bare domain.
        assert!(M::Domain.matches_with(
            "https://mybank.com",
            "https://secure.portal.mybank.org",
            &groups
        ));
        // Custom groups never leak across schemes...
        assert!(!M::Domain.matches_with(
            "androidapp://com.mybank.app",
            "https://mybank.com",
            &groups
        ));
        // ...and a lookalike host is not covered by the group entry.
        assert!(!M::Domain.matches_with(
            "https://evil-mybank.org",
            "https://portal.mybank.org",
            &groups
        ));
        // Without groups, behavior identical to before.
        assert!(!M::Domain.matches_with(
            "https://portal.mybank.org",
            "https://mybank.com/login",
            &[]
        ));
    }

    #[test]
    fn domain_strategy_equivalence_groups() {
        // Bitwarden global equivalent domains (bundled list).
        assert!(M::Domain.matches("https://google.com", "https://youtube.com/watch"));
        assert!(M::Domain.matches("https://apple.com", "https://icloud.com"));
        assert!(!M::Domain.matches("https://mail.google.com", "https://icloud.com"));
        assert!(!M::Domain.matches("https://google.com", "https://apple.com"));
        // Scheme isolation still applies inside groups.
        assert!(!M::Domain.matches(
            "androidapp://com.google.android.youtube",
            "https://youtube.com"
        ));
        // Case + trailing noise handled via host normalization.
        assert!(M::Domain.matches("https://Apple.com", "https://www.icloud.com"));
    }

    #[test]
    fn domain_strategy_is_scheme_compatible_only() {
        // App packages never match web URIs under Domain: package hosts land
        // in their own TLD ("android"), so the registrable domains differ.
        assert!(!M::Domain.matches("https://github.com", "androidapp://com.github.android"));
        assert!(M::Domain.matches(
            "androidapp://com.github.android",
            "androidapp://com.github.android"
        ));
    }

    #[test]
    fn host_strategy_is_exact_host() {
        assert!(M::Host.matches(
            "https://login.github.com",
            "https://login.github.com/signin"
        ));
        assert!(!M::Host.matches("https://login.github.com", "https://gist.github.com"));
        // ports ignored for host comparison
        assert!(M::Host.matches("https://x.com:8443", "https://x.com"));
        assert!(M::Host.matches("x.com", "https://X.com/"));
    }

    #[test]
    fn starts_with_strategy_prefixes_path() {
        assert!(M::StartsWith.matches("https://x.com/app", "https://x.com/app/page"));
        assert!(M::StartsWith.matches("https://x.com", "https://x.com/anything"));
        assert!(!M::StartsWith.matches("https://x.com/app", "https://x.com/application"));
        // Entry with trailing slash still matches child paths (review #4).
        assert!(M::StartsWith.matches("https://x.com/app/", "https://x.com/app/page"));
        assert!(!M::StartsWith.matches("https://x.com", "https://evil.com/https://x.com"));
    }

    #[test]
    fn scheme_isolation_app_vs_web() {
        // review #5: no strategy may cross androidapp:// and web origins.
        assert!(!M::Host.matches("androidapp://com.example", "https://com.example"));
        assert!(!M::Host.matches("https://com.example", "androidapp://com.example"));
        assert!(!M::Domain.matches("androidapp://com.example", "https://example"));
        assert!(!M::StartsWith.matches("https://com.example", "androidapp://com.example/x"));
        assert!(!M::Exact.matches("androidapp://com.example", "https://com.example"));
        // Same-scheme pairs keep matching.
        assert!(M::Host.matches("androidapp://com.example", "androidapp://com.example"));
        assert!(M::Domain.matches("https://com.example", "https://www.com.example"));
    }

    #[test]
    fn app_candidates_reverse_labels() {
        use super::app_domain_candidates;
        assert_eq!(app_domain_candidates("com.mybank.app"), vec!["mybank.com"]);
        assert_eq!(
            app_domain_candidates("com.github.android"),
            vec!["github.com"]
        );
        // br.com.mybank.app: com.br is a public suffix, app.mybank fails the
        // TLD hint; only the real registrable survives.
        assert_eq!(
            app_domain_candidates("br.com.mybank.app"),
            vec!["mybank.com"]
        );
    }

    #[test]
    fn app_candidates_reject_garbage() {
        use super::app_domain_candidates;
        // Too short, empty, unknown TLDs.
        assert!(app_domain_candidates("mybank").is_empty());
        assert!(app_domain_candidates("").is_empty());
        // First label not a known TLD: no valid pair.
        assert!(app_domain_candidates("mybank.weirdtld").is_empty());
        // com.weirdtld legitimately yields the com pair.
        assert_eq!(app_domain_candidates("com.weirdtld"), vec!["weirdtld.com"]);
        // org.mybank.weirdtld still yields the valid org pair.
        assert_eq!(
            app_domain_candidates("org.mybank.weirdtld"),
            vec!["mybank.org"]
        );
        // Deduped, capped.
        let c = app_domain_candidates("com.example.com");
        assert_eq!(c, vec!["example.com"]);
    }

    #[test]
    fn web_registrable_rejects_app_scheme() {
        use super::web_uri_registrable;
        assert!(web_uri_registrable("androidapp://com.mybank.app").is_none());
        assert_eq!(
            web_uri_registrable("https://login.mybank.com/signin"),
            Some("mybank.com".into())
        );
        assert_eq!(web_uri_registrable("mybank.com"), Some("mybank.com".into()));
        assert!(web_uri_registrable("not a host").is_none());
    }

    #[test]
    fn exact_strategy_requires_full_url_equality() {
        assert!(M::Exact.matches("https://x.com/login", "https://x.com/login"));
        assert!(M::Exact.matches("https://x.com/", "https://x.com"));
        assert!(M::Exact.matches("https://x.com:443/a", "https://x.com/a"));
        assert!(!M::Exact.matches("https://x.com/login", "https://x.com/login?next=/"));
    }

    #[test]
    fn regex_strategy_matches_pattern_against_target() {
        assert!(M::Regex.matches(
            "https://x\\.com/.*/login",
            "https://x.com/deep/nested/login"
        ));
        assert!(!M::Regex.matches("https://x\\.com/", "https://evil.com/"));
        // invalid regex fails closed
        assert!(!M::Regex.matches("([unclosed", "https://x.com"));
    }

    #[test]
    fn garbage_inputs_fail_closed() {
        for s in [M::Domain, M::Host, M::StartsWith, M::Exact] {
            assert!(!s.matches("", "https://x.com"));
            assert!(!s.matches("https://x.com", "  "));
        }
    }

    #[test]
    fn proptest_host_strategy_is_symmetric() {
        let strategy = proptest::prelude::prop_oneof![
            proptest::prelude::Just("a.example.com"),
            proptest::prelude::Just("b.example.co.uk"),
            proptest::prelude::Just("xn--nxasmq6b.example"),
        ];
        proptest::proptest!(|(a in &strategy, b in &strategy)| {
            let res_ab = M::Host.matches(a, b);
            let res_ba = M::Host.matches(b, a);
            proptest::prop_assert_eq!(res_ab, res_ba);
        });
    }

    #[test]
    fn proptest_never_and_domain_invariants() {
        let hosts = proptest::prelude::prop_oneof![
            proptest::prelude::Just("site.example"),
            proptest::prelude::Just("sub.site.example"),
            proptest::prelude::Just("other.example"),
        ];
        proptest::proptest!(|(entry in &hosts, target in &hosts)| {
            proptest::prop_assert!(!M::Never.matches(entry, target));
            let same_site = registrable_domain_test(entry) == registrable_domain_test(target);
            proptest::prop_assert_eq!(M::Domain.matches(entry, target), same_site || entry == target);
        });
    }

    fn registrable_domain_test(host: &str) -> Option<String> {
        uri_host(host).and_then(|h| registrable_domain(&h))
    }

    #[test]
    fn h6_debug_redacts_secret_cipher_fields() {
        let mut card = CardData::default();
        card.cardholder_name = Some("Alice".into());
        card.brand = Some("Visa".into());
        card.number = Some("4111222233334444".into());
        card.code = Some("999".into());

        let mut id = IdentityData::default();
        id.first_name = Some("Alice".into());
        id.ssn = Some("123-45-6789".into());
        id.passport_number = Some("P123456".into());
        id.license_number = Some("DL987".into());

        let mut ssh = SshKeyData::default();
        ssh.private_key = Some("PRIVATE-SSH-SECRET".into());
        ssh.public_key = Some("ssh-ed25519 AAAA".into());

        let mut sign = SigningKeyData::default();
        sign.private_key = Some("SIGN-KEY-SECRET".into());
        sign.passphrase = Some("KEY-PASS-SECRET".into());

        let mut bank = BankAccountData::default();
        bank.account_number = Some("ACC-998877".into());
        bank.routing_number = Some("RTN-112233".into());
        bank.pin = Some("4321".into());
        bank.iban = Some("DE89370400440532013000".into());

        let mut dl = DriversLicenseData::default();
        dl.license_number = Some("DRV-556677".into());

        let mut pass = PassportData::default();
        pass.passport_number = Some("PASS-889900".into());
        pass.national_identification_number = Some("NIN-776655".into());

        let out = format!("{card:?} {id:?} {ssh:?} {sign:?} {bank:?} {dl:?} {pass:?}");
        for secret in [
            "4111222233334444",
            "999",
            "123-45-6789",
            "P123456",
            "DL987",
            "PRIVATE-SSH-SECRET",
            "SIGN-KEY-SECRET",
            "KEY-PASS-SECRET",
            "ACC-998877",
            "RTN-112233",
            "4321",
            "DE89370400440532013000",
            "DRV-556677",
            "PASS-889900",
            "NIN-776655",
        ] {
            assert!(!out.contains(secret), "H6: Debug output leaked {secret}");
        }
        assert!(out.contains("[REDACTED]"));
    }
}
