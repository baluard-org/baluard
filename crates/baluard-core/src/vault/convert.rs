//! Cipher type conversion (ADR 0125). One planner decides where every
//! source field goes: mapped onto the target kind, parked in a Hidden or
//! Text custom field, appended to notes as text, or dropped as bare
//! metadata. Clients render the report; they never re-derive it.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{CipherKind, CustomField, CustomFieldType};

/// Kinds a cipher may convert INTO. `SshKey` and `SigningKey` are absent on
/// purpose: an empty-key target is useless and older builds reject the
/// newest signing-key schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConversionTarget {
    Login,
    SecureNote,
    Card,
    Identity,
    BankAccount,
    DriversLicense,
    Passport,
}

impl ConversionTarget {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "login" => Ok(Self::Login),
            "secureNote" => Ok(Self::SecureNote),
            "card" => Ok(Self::Card),
            "identity" => Ok(Self::Identity),
            "bankAccount" => Ok(Self::BankAccount),
            "driversLicense" => Ok(Self::DriversLicense),
            "passport" => Ok(Self::Passport),
            other => Err(format!(
                "cannot convert into {other}: that entry type is not a conversion target"
            )),
        }
    }

    fn kind(self) -> CipherKind {
        match self {
            Self::Login => CipherKind::Login(Default::default()),
            Self::SecureNote => CipherKind::SecureNote,
            Self::Card => CipherKind::Card(Default::default()),
            Self::Identity => CipherKind::Identity(Default::default()),
            Self::BankAccount => CipherKind::BankAccount(Default::default()),
            Self::DriversLicense => CipherKind::DriversLicense(Default::default()),
            Self::Passport => CipherKind::Passport(Default::default()),
        }
    }

    /// Target-side field table: only keys shared with the source table and
    /// of the same category map directly. Everything else disperses by the
    /// disposition rules, so a name-like field never silently maps onto a
    /// differently-meaning one (Identity username -> Login username is a
    /// map; Card cardholder_name is not).
    fn map_keys(self) -> &'static [(&'static str, Cat)] {
        match self {
            Self::Login => &[("username", Cat::Text)],
            Self::SecureNote => &[],
            Self::Card => &[],
            Self::Identity => &[("username", Cat::Text)],
            Self::BankAccount => &[],
            Self::DriversLicense => &[
                ("issuing_country", Cat::Text),
                ("issue_date", Cat::Text),
                ("expiration_date", Cat::Text),
            ],
            Self::Passport => &[
                ("issuing_country", Cat::Text),
                ("issue_date", Cat::Text),
                ("expiration_date", Cat::Text),
            ],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversionRefusal {
    SameKind,
    SourceSigningKey,
    PasskeysPresent,
}

impl ConversionRefusal {
    pub fn message(&self) -> String {
        match self {
            Self::SameKind => "the entry already has that type".to_string(),
            Self::SourceSigningKey => {
                "signing keys cannot be converted: the key and its certificates would be lost"
                    .to_string()
            }
            Self::PasskeysPresent => {
                "this entry holds passkeys: delete them first, then convert".to_string()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveKind {
    Mapped,
    HiddenField,
    TextField,
    Notes,
    Dropped,
}

/// Report row for the UI. Labels only, never values.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveRecord {
    pub label: String,
    pub to: MoveKind,
}

#[derive(Debug)]
pub struct ConversionPlan {
    pub target_kind: CipherKind,
    pub custom_fields: Vec<CustomField>,
    pub notes_block: String,
    pub moves: Vec<MoveRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cat {
    Secret,
    Text,
    List,
    Meta,
}

use Cat::{List, Meta, Secret, Text};

/// Source-side field tables. Key order is the report order. The TOTP label
/// must contain "seed": the MCP login projection filters custom fields by
/// seed-like names (baluard-mcp policy.rs is_seed_like).
const LOGIN_FIELDS: &[(&str, &str, Cat)] = &[
    ("username", "Username", Text),
    ("password", "Password", Secret),
    ("uris", "URI", List),
    ("totp_uri", "TOTP seed", Secret),
    ("autofill_on_page_load", "Autofill on page load", Meta),
    ("password_revision_date", "Password revision date", Meta),
    ("favicon", "Favicon", Meta),
];

const CARD_FIELDS: &[(&str, &str, Cat)] = &[
    ("cardholder_name", "Cardholder name", Text),
    ("brand", "Brand", Text),
    ("number", "Card number", Secret),
    ("exp_month", "Expiry month", Text),
    ("exp_year", "Expiry year", Text),
    ("code", "CVV", Secret),
];

const IDENTITY_FIELDS: &[(&str, &str, Cat)] = &[
    ("title", "Title", Text),
    ("first_name", "First name", Text),
    ("middle_name", "Middle name", Text),
    ("last_name", "Last name", Text),
    ("username", "Username", Text),
    ("company", "Company", Text),
    ("email", "Email", Text),
    ("phone", "Phone", Text),
    ("city", "City", Text),
    ("state", "State", Text),
    ("postal_code", "Postal code", Text),
    ("country", "Country", Text),
    ("ssn", "SSN", Secret),
    ("passport_number", "Passport number", Secret),
    ("license_number", "License number", Text),
];

const SSH_KEY_FIELDS: &[(&str, &str, Cat)] = &[
    ("private_key", "Private key", Secret),
    ("public_key", "Public key", Text),
    ("key_fingerprint", "Fingerprint", Text),
    ("serve_via_agent", "Serve via agent", Meta),
];

const BANK_ACCOUNT_FIELDS: &[(&str, &str, Cat)] = &[
    ("bank_name", "Bank name", Text),
    ("name_on_account", "Name on account", Text),
    ("account_type", "Account type", Text),
    ("account_number", "Account number", Secret),
    ("routing_number", "Routing number", Text),
    ("branch_number", "Branch number", Text),
    ("pin", "PIN", Secret),
    ("swift_code", "SWIFT code", Text),
    ("iban", "IBAN", Text),
    ("bank_contact_phone", "Bank contact phone", Text),
];

const DRIVERS_LICENSE_FIELDS: &[(&str, &str, Cat)] = &[
    ("first_name", "First name", Text),
    ("middle_name", "Middle name", Text),
    ("last_name", "Last name", Text),
    ("date_of_birth", "Date of birth", Text),
    ("license_number", "License number", Text),
    ("issuing_country", "Issuing country", Text),
    ("issuing_state", "Issuing state", Text),
    ("issue_date", "Issue date", Text),
    ("expiration_date", "Expiration date", Text),
    ("issuing_authority", "Issuing authority", Text),
    ("license_class", "License class", Text),
];

const PASSPORT_FIELDS: &[(&str, &str, Cat)] = &[
    ("surname", "Surname", Text),
    ("given_name", "Given name", Text),
    ("date_of_birth", "Date of birth", Text),
    ("sex", "Sex", Text),
    ("birth_place", "Birth place", Text),
    ("nationality", "Nationality", Text),
    ("issuing_country", "Issuing country", Text),
    ("passport_number", "Passport number", Secret),
    ("passport_type", "Passport type", Text),
    (
        "national_identification_number",
        "National ID number",
        Secret,
    ),
    ("issuing_authority", "Issuing authority", Text),
    ("issue_date", "Issue date", Text),
    ("expiration_date", "Expiration date", Text),
];

fn source_label(kind: &CipherKind) -> &'static str {
    match kind {
        CipherKind::Login(_) => "Login",
        CipherKind::SecureNote => "Secure note",
        CipherKind::Card(_) => "Card",
        CipherKind::Identity(_) => "Identity",
        CipherKind::SshKey(_) => "SSH key",
        CipherKind::BankAccount(_) => "Bank account",
        CipherKind::DriversLicense(_) => "Driver's license",
        CipherKind::Passport(_) => "Passport",
        CipherKind::SigningKey(_) => "Signing key",
    }
}

fn source_fields(kind: &CipherKind) -> &'static [(&'static str, &'static str, Cat)] {
    match kind {
        CipherKind::Login(_) => LOGIN_FIELDS,
        CipherKind::SecureNote => &[],
        CipherKind::Card(_) => CARD_FIELDS,
        CipherKind::Identity(_) => IDENTITY_FIELDS,
        CipherKind::SshKey(_) => SSH_KEY_FIELDS,
        CipherKind::BankAccount(_) => BANK_ACCOUNT_FIELDS,
        CipherKind::DriversLicense(_) => DRIVERS_LICENSE_FIELDS,
        CipherKind::Passport(_) => PASSPORT_FIELDS,
        CipherKind::SigningKey(_) => &[],
    }
}

/// Write a mapped value into the freshly built target kind. Only the keys
/// shared across source and target tables appear here, kept in sync with
/// `ConversionTarget::map_keys`.
fn populate(target: ConversionTarget, key: &str, value: &str, kind: &mut CipherKind) -> bool {
    match (target, key) {
        (ConversionTarget::Login, "username") => match kind {
            CipherKind::Login(d) => {
                d.username = Some(value.to_string());
                true
            }
            _ => false,
        },
        (ConversionTarget::Identity, "username") => match kind {
            CipherKind::Identity(d) => {
                d.username = Some(value.to_string());
                true
            }
            _ => false,
        },
        (
            ConversionTarget::DriversLicense,
            k @ ("issuing_country" | "issue_date" | "expiration_date"),
        ) => match kind {
            CipherKind::DriversLicense(d) => {
                match k {
                    "issuing_country" => d.issuing_country = Some(value.to_string()),
                    "issue_date" => d.issue_date = Some(value.to_string()),
                    _ => d.expiration_date = Some(value.to_string()),
                }
                true
            }
            _ => false,
        },
        (
            ConversionTarget::Passport,
            k @ ("issuing_country" | "issue_date" | "expiration_date"),
        ) => match kind {
            CipherKind::Passport(d) => {
                match k {
                    "issuing_country" => d.issuing_country = Some(value.to_string()),
                    "issue_date" => d.issue_date = Some(value.to_string()),
                    _ => d.expiration_date = Some(value.to_string()),
                }
                true
            }
            _ => false,
        },
        _ => false,
    }
}

/// Decide the conversion before anything is written. `date_label` stamps
/// the notes block header (route-supplied, human formatted).
pub fn plan_conversion(
    source: &CipherKind,
    target: ConversionTarget,
    date_label: &str,
) -> Result<ConversionPlan, ConversionRefusal> {
    if std::mem::discriminant(source) == std::mem::discriminant(&target.kind()) {
        return Err(ConversionRefusal::SameKind);
    }
    if matches!(source, CipherKind::SigningKey(_)) {
        return Err(ConversionRefusal::SourceSigningKey);
    }
    if let CipherKind::Login(d) = source
        && d.fido2_credentials.as_ref().is_some_and(|p| !p.is_empty())
    {
        return Err(ConversionRefusal::PasskeysPresent);
    }

    let source_value = serde_json::to_value(source).unwrap_or(Value::Null);
    let data = source_value.get("data").cloned().unwrap_or(Value::Null);

    let mut target_kind = target.kind();
    let mut custom_fields = Vec::new();
    let mut note_lines = Vec::new();
    let mut moves = Vec::new();

    for (key, label, cat) in source_fields(source) {
        let present = data.get(key);
        let has_value = match present {
            Some(Value::String(s)) => !s.is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(Value::Bool(b)) => *b,
            Some(Value::Number(n)) => n.as_f64().is_some_and(|n| n != 0.0),
            Some(Value::Object(_)) => true,
            _ => false,
        };
        if !has_value {
            continue;
        }
        let maps = target
            .map_keys()
            .iter()
            .any(|(k, c)| *k == *key && *c == *cat);
        if maps
            && populate(
                target,
                key,
                present.and_then(|v| v.as_str()).unwrap_or(""),
                &mut target_kind,
            )
        {
            moves.push(MoveRecord {
                label: label.to_string(),
                to: MoveKind::Mapped,
            });
            continue;
        }
        match cat {
            Secret => {
                custom_fields.push(CustomField {
                    name: format!("{label} (old)"),
                    value: present.and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    field_type: CustomFieldType::Hidden,
                });
                moves.push(MoveRecord {
                    label: label.to_string(),
                    to: MoveKind::HiddenField,
                });
            }
            Text => {
                custom_fields.push(CustomField {
                    name: format!("{label} (old)"),
                    value: present.and_then(|v| v.as_str()).unwrap_or("").to_string(),
                    field_type: CustomFieldType::Text,
                });
                moves.push(MoveRecord {
                    label: label.to_string(),
                    to: MoveKind::TextField,
                });
            }
            List => {
                if let Some(Value::Array(items)) = present {
                    for item in items {
                        let line = item
                            .get("uri")
                            .and_then(|u| u.as_str())
                            .map(str::to_string)
                            .unwrap_or_else(|| item.to_string());
                        note_lines.push(format!("{label}: {line}"));
                    }
                }
                moves.push(MoveRecord {
                    label: label.to_string(),
                    to: MoveKind::Notes,
                });
            }
            Meta => {
                moves.push(MoveRecord {
                    label: label.to_string(),
                    to: MoveKind::Dropped,
                });
            }
        }
    }

    let notes_block = if note_lines.is_empty() {
        String::new()
    } else {
        let mut block = format!(
            "----- Converted from {} on {} -----\n",
            source_label(source),
            date_label
        );
        block.push_str(&note_lines.join("\n"));
        block
    };

    Ok(ConversionPlan {
        target_kind,
        custom_fields,
        notes_block,
        moves,
    })
}

/// Merge the conversion block under existing notes. Existing text is never
/// replaced.
pub fn append_notes(existing: &str, block: &str) -> String {
    if block.is_empty() {
        return existing.to_string();
    }
    if existing.is_empty() {
        return block.to_string();
    }
    format!("{existing}\n\n{block}")
}

/// First free name among `taken`: `base`, then `base_1`, `base_2`, ... Used
/// both by conversion moves and by the update-path password salvage so a
/// parked value can never collide into an existing field.
pub fn unique_custom_field_name(taken: &[CustomField], base: &str) -> String {
    let exists = |n: &str| taken.iter().any(|f| f.name == n);
    if !exists(base) {
        return base.to_string();
    }
    for n in 1.. {
        let candidate = format!("{base}_{n}");
        if !exists(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{LoginData, LoginUri, PasskeyData};

    fn login(
        username: Option<&str>,
        password: Option<&str>,
        totp: Option<&str>,
        uris: Vec<&str>,
    ) -> CipherKind {
        let mut d = LoginData::default();
        d.username = username.map(str::to_string);
        d.password = password.map(str::to_string);
        d.uris = uris
            .into_iter()
            .map(|u| LoginUri {
                uri: u.to_string(),
                match_strategy: Default::default(),
            })
            .collect();
        d.totp_uri = totp.map(str::to_string);
        CipherKind::Login(d)
    }

    fn login_with_passkeys() -> CipherKind {
        let mut d = LoginData::default();
        d.fido2_credentials = Some(vec![PasskeyData::default()]);
        CipherKind::Login(d)
    }

    #[test]
    fn parse_rejects_key_targets() {
        assert!(ConversionTarget::parse("sshKey").is_err());
        assert!(ConversionTarget::parse("signingKey").is_err());
        assert!(ConversionTarget::parse("secureNote").is_ok());
    }

    #[test]
    fn refuses_same_kind() {
        let k = login(Some("u"), Some("p"), None, vec![]);
        let err = plan_conversion(&k, ConversionTarget::Login, "2026-12-13").unwrap_err();
        assert_eq!(err, ConversionRefusal::SameKind);
    }

    #[test]
    fn refuses_signing_key_source() {
        let k = CipherKind::SigningKey(Default::default());
        let err = plan_conversion(&k, ConversionTarget::SecureNote, "2026-12-13").unwrap_err();
        assert_eq!(err, ConversionRefusal::SourceSigningKey);
    }

    #[test]
    fn refuses_login_with_passkeys() {
        let k = login_with_passkeys();
        let err = plan_conversion(&k, ConversionTarget::SecureNote, "2026-12-13").unwrap_err();
        assert_eq!(err, ConversionRefusal::PasskeysPresent);
    }

    #[test]
    fn login_to_secure_note_disposition() {
        let k = login(
            Some("user@example.com"),
            Some("hunter2"),
            Some("otpauth://totp/x"),
            vec!["https://a.example", "https://b.example"],
        );
        let plan =
            plan_conversion(&k, ConversionTarget::SecureNote, "2026-12-13").expect("converts");
        let to = |m: &MoveRecord| m.to;
        fn labeled(m: &MoveRecord) -> &str {
            &m.label
        }
        assert_eq!(
            plan.moves.iter().map(labeled).collect::<Vec<_>>(),
            ["Username", "Password", "URI", "TOTP seed"]
        );
        assert_eq!(to(&plan.moves[0]), MoveKind::TextField);
        assert_eq!(to(&plan.moves[1]), MoveKind::HiddenField);
        assert_eq!(to(&plan.moves[2]), MoveKind::Notes);
        assert_eq!(to(&plan.moves[3]), MoveKind::HiddenField);

        assert_eq!(plan.custom_fields.len(), 3);
        assert_eq!(plan.custom_fields[0].name, "Username (old)");
        assert_eq!(plan.custom_fields[0].field_type, CustomFieldType::Text);
        assert_eq!(plan.custom_fields[1].name, "Password (old)");
        assert_eq!(plan.custom_fields[1].field_type, CustomFieldType::Hidden);
        // MCP login reads filter custom fields by seed-like names; the
        // converted seed must keep that defense.
        assert!(plan.custom_fields[2].name.contains("seed"));
        assert_eq!(plan.custom_fields[2].value, "otpauth://totp/x");

        assert!(
            plan.notes_block
                .starts_with("----- Converted from Login on 2026-12-13 -----")
        );
        assert!(plan.notes_block.contains("URI: https://a.example"));
        assert!(plan.notes_block.contains("URI: https://b.example"));
        assert!(matches!(plan.target_kind, CipherKind::SecureNote));
    }

    #[test]
    fn identity_to_login_maps_username() {
        let mut id = crate::types::IdentityData::default();
        id.username = Some("user@example.com".to_string());
        id.ssn = Some("123-45-6789".to_string());
        let k = CipherKind::Identity(id);
        let plan = plan_conversion(&k, ConversionTarget::Login, "2026-12-13").expect("converts");
        let target = match &plan.target_kind {
            CipherKind::Login(d) => d.username.clone().unwrap(),
            _ => panic!("target is a login"),
        };
        assert_eq!(target, "user@example.com");
        assert!(
            plan.custom_fields
                .iter()
                .all(|f| !f.name.contains("Username"))
        );
        let ssn = plan
            .custom_fields
            .iter()
            .find(|f| f.name == "SSN (old)")
            .expect("ssn parked");
        assert_eq!(ssn.field_type, CustomFieldType::Hidden);
    }

    #[test]
    fn card_to_login_keeps_cardholder_name_out_of_username() {
        let mut card = crate::types::CardData::default();
        card.cardholder_name = Some("J. Doe".to_string());
        card.number = Some("4111".to_string());
        let k = CipherKind::Card(card);
        let plan = plan_conversion(&k, ConversionTarget::Login, "2026-12-13").expect("converts");
        let username = match &plan.target_kind {
            CipherKind::Login(d) => d.username.clone(),
            _ => panic!("target is a login"),
        };
        assert_eq!(username, None);
        let holder = plan
            .custom_fields
            .iter()
            .find(|f| f.name == "Cardholder name (old)")
            .expect("cardholder name parked as text");
        assert_eq!(holder.field_type, CustomFieldType::Text);
        assert_eq!(holder.value, "J. Doe");
    }

    #[test]
    fn drivers_license_to_passport_maps_shared_fields() {
        let mut dl = crate::types::DriversLicenseData::default();
        dl.issuing_country = Some("CL".to_string());
        dl.issue_date = Some("2020-01-01".to_string());
        dl.expiration_date = Some("2030-01-01".to_string());
        dl.license_number = Some("L-1".to_string());
        let k = CipherKind::DriversLicense(dl);
        let plan = plan_conversion(&k, ConversionTarget::Passport, "2026-12-13").expect("converts");
        let mapped: Vec<&str> = plan
            .moves
            .iter()
            .filter(|m| m.to == MoveKind::Mapped)
            .map(|m| m.label.as_str())
            .collect();
        assert_eq!(mapped, ["Issuing country", "Issue date", "Expiration date"]);
        match &plan.target_kind {
            CipherKind::Passport(d) => {
                assert_eq!(d.issuing_country.as_deref(), Some("CL"));
                assert_eq!(d.issue_date.as_deref(), Some("2020-01-01"));
                assert_eq!(d.expiration_date.as_deref(), Some("2030-01-01"));
            }
            _ => panic!("target is a passport"),
        }
        assert!(
            plan.custom_fields
                .iter()
                .any(|f| f.name == "License number (old)")
        );
    }

    #[test]
    fn empty_values_produce_no_moves() {
        let k = login(None, None, None, vec![]);
        let plan =
            plan_conversion(&k, ConversionTarget::SecureNote, "2026-12-13").expect("converts");
        assert!(plan.moves.is_empty());
        assert!(plan.custom_fields.is_empty());
        assert!(plan.notes_block.is_empty());
    }

    #[test]
    fn secure_note_source_produces_no_block() {
        let plan = plan_conversion(
            &CipherKind::SecureNote,
            ConversionTarget::Card,
            "2026-12-13",
        )
        .expect("converts");
        assert!(plan.moves.is_empty());
        assert!(plan.notes_block.is_empty());
        assert!(matches!(plan.target_kind, CipherKind::Card(_)));
    }

    /// The frozen pair matrix: every source kind x every target either
    /// converts or refuses for exactly the two ruled reasons.
    #[test]
    fn pair_matrix_holds() {
        let sources: Vec<CipherKind> = vec![
            login(None, None, None, vec![]),
            login(Some("u"), Some("p"), Some("otpauth://t"), vec!["https://a"]),
            login_with_passkeys(),
            CipherKind::SecureNote,
            CipherKind::Card(Default::default()),
            CipherKind::Identity(Default::default()),
            CipherKind::SshKey(Default::default()),
            CipherKind::BankAccount(Default::default()),
            CipherKind::DriversLicense(Default::default()),
            CipherKind::Passport(Default::default()),
            CipherKind::SigningKey(Default::default()),
        ];
        let targets = [
            ConversionTarget::Login,
            ConversionTarget::SecureNote,
            ConversionTarget::Card,
            ConversionTarget::Identity,
            ConversionTarget::BankAccount,
            ConversionTarget::DriversLicense,
            ConversionTarget::Passport,
        ];
        for source in &sources {
            for target in targets {
                let same = std::mem::discriminant(source) == std::mem::discriminant(&target.kind());
                let result = plan_conversion(source, target, "2026-12-13");
                if same {
                    assert_eq!(result.unwrap_err(), ConversionRefusal::SameKind);
                } else if matches!(source, CipherKind::SigningKey(_)) {
                    assert_eq!(result.unwrap_err(), ConversionRefusal::SourceSigningKey);
                } else if let CipherKind::Login(d) = source
                    && d.fido2_credentials.is_some()
                {
                    assert_eq!(result.unwrap_err(), ConversionRefusal::PasskeysPresent);
                } else {
                    assert!(result.is_ok(), "{source:?} -> {target:?} must convert");
                }
            }
        }
    }

    #[test]
    fn append_notes_keeps_existing_text() {
        assert_eq!(append_notes("keep me", "BLOCK"), "keep me\n\nBLOCK");
        assert_eq!(append_notes("", "BLOCK"), "BLOCK");
        assert_eq!(append_notes("keep me", ""), "keep me");
    }
}
