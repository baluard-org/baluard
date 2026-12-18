//! Export module.
//!
//! BW-compatible JSON export, BW-compatible CSV export, and Baluard encrypted JSON export.

use crate::types::*;
use base64::Engine;

/// BW JSON export structures
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportJson {
    encrypted: bool,
    folders: Vec<BwExportFolder>,
    items: Vec<BwExportItem>,
}

#[derive(Debug, serde::Serialize)]
struct BwExportFolder {
    id: String,
    name: String,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportItem {
    id: String,
    name: String,
    r#type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder_id: Option<String>,
    favorite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    notes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    login: Option<BwExportLogin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secure_note: Option<BwExportSecureNote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    card: Option<BwExportCard>,
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<BwExportIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_key: Option<BwExportSshKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bank_account: Option<crate::types::BankAccountData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    drivers_license: Option<crate::types::DriversLicenseData>,
    #[serde(skip_serializing_if = "Option::is_none")]
    passport: Option<crate::types::PassportData>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<BwExportField>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    password_history: Vec<BwExportHistoryEntry>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportLogin {
    username: Option<String>,
    password: Option<String>,
    uris: Vec<BwExportUri>,
    #[serde(skip_serializing_if = "Option::is_none")]
    totp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_revision_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fido2_credentials: Option<Vec<BwExportFido2Credential>>,
}

#[derive(Debug, serde::Serialize)]
struct BwExportUri {
    uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    match_value: Option<u8>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportFido2Credential {
    credential_id: Option<String>,
    key_type: Option<String>,
    key_algorithm: Option<String>,
    key_curve: Option<String>,
    key_value: Option<String>,
    rp_id: Option<String>,
    user_handle: Option<String>,
    user_name: Option<String>,
    counter: Option<String>,
    rp_name: Option<String>,
    user_display_name: Option<String>,
    discoverable: Option<String>,
    creation_date: Option<String>,
}

/// Convert unix timestamp (seconds) to ISO 8601 UTC string ("YYYY-MM-DDTHH:MM:SSZ").
/// Uses the civil_from_days algorithm (Hinnant) for correctness without chrono.
fn format_unix_timestamp_as_iso8601(secs: u64) -> String {
    let days_since_epoch = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;

    // Hinnant civil_from_days
    let z = days_since_epoch + 719468;
    let era = if z >= 0 {
        z / 146097
    } else {
        (z - 146096) / 146097
    };
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 4 + doe / 100 - doe / 400) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, hour, minute, second
    )
}

fn passkey_data_to_bw_export(pk: &crate::types::PasskeyData) -> BwExportFido2Credential {
    BwExportFido2Credential {
        credential_id: Some(pk.credential_id.clone()),
        key_type: Some(pk.key_type.clone()),
        key_algorithm: Some(pk.key_algorithm.clone()),
        key_curve: Some(pk.key_curve.clone()),
        key_value: Some(pk.key_value.clone()),
        rp_id: Some(pk.rp_id.clone()),
        user_handle: pk
            .user_handle
            .as_ref()
            .map(|h| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(h)),
        user_name: pk.user_name.clone(),
        counter: Some(pk.counter.to_string()),
        rp_name: pk.rp_name.clone(),
        user_display_name: pk.user_display_name.clone(),
        discoverable: Some("true".to_string()),
        creation_date: if pk.creation_date > 0 {
            // BW expects ISO 8601 (e.g. "2024-06-12T10:00:00Z").
            // Simple UTC conversion without chrono dependency.
            Some(format_unix_timestamp_as_iso8601(pk.creation_date))
        } else {
            None
        },
    }
}

#[derive(Debug, serde::Serialize)]
struct BwExportSecureNote {
    r#type: u8,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportCard {
    cardholder_name: Option<String>,
    brand: Option<String>,
    number: Option<String>,
    exp_month: Option<String>,
    exp_year: Option<String>,
    code: Option<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportIdentity {
    title: Option<String>,
    first_name: Option<String>,
    middle_name: Option<String>,
    last_name: Option<String>,
    username: Option<String>,
    company: Option<String>,
    email: Option<String>,
    phone: Option<String>,
    address1: Option<String>,
    address2: Option<String>,
    address3: Option<String>,
    city: Option<String>,
    state: Option<String>,
    postal_code: Option<String>,
    country: Option<String>,
    ssn: Option<String>,
    passport_number: Option<String>,
    license_number: Option<String>,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportSshKey {
    private_key: Option<String>,
    public_key: Option<String>,
    key_fingerprint: Option<String>,
}

#[derive(Debug, serde::Serialize)]
struct BwExportField {
    name: String,
    value: Option<String>,
    r#type: u8,
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct BwExportHistoryEntry {
    password: String,
    last_used_date: String,
}

fn strategy_to_bw(s: UriMatchStrategy) -> u8 {
    match s {
        UriMatchStrategy::Domain => 0,
        UriMatchStrategy::Host => 1,
        UriMatchStrategy::StartsWith => 2,
        UriMatchStrategy::Exact => 3,
        UriMatchStrategy::Regex => 4,
        UriMatchStrategy::Never => 5,
    }
}

fn field_type_to_bw(ft: &CustomFieldType) -> u8 {
    match ft {
        CustomFieldType::Text => 0,
        CustomFieldType::Hidden => 1,
        CustomFieldType::Boolean => 2,
        CustomFieldType::Linked(_) => 0, // exported as text
    }
}

/// Export ciphers as BW-compatible JSON.
///
/// `folders`: slice of (id, name) pairs for folder resolution.
pub fn export_bw_json(
    ciphers: &[Cipher],
    folders: &[(uuid::Uuid, String)],
) -> Result<String, String> {
    let bw_folders: Vec<BwExportFolder> = folders
        .iter()
        .map(|(id, name)| BwExportFolder {
            id: id.to_string(),
            name: name.clone(),
        })
        .collect();

    let mut items = Vec::new();

    for cipher in ciphers {
        let bw_type = match &cipher.kind {
            CipherKind::Login(_) => 1,
            CipherKind::SecureNote => 2,
            CipherKind::Card(_) => 3,
            CipherKind::Identity(_) => 4,
            CipherKind::SshKey(_) => 5,
            CipherKind::BankAccount(_) => 6,
            CipherKind::DriversLicense(_) => 7,
            CipherKind::Passport(_) => 8,
            // D81: Bitwarden has no signing-key type, so the entry exports
            // as a secure note whose key material rides hidden fields.
            CipherKind::SigningKey(_) => 2,
        };

        let mut signing_fields: Vec<BwExportField> = Vec::new();
        let (login, secure_note, card, identity, ssh_key, bank_account, drivers_license, passport) =
            match &cipher.kind {
                CipherKind::Login(data) => (
                    Some(BwExportLogin {
                        username: data.username.clone(),
                        password: data.password.clone(),
                        uris: data
                            .uris
                            .iter()
                            .map(|u| BwExportUri {
                                uri: u.uri.clone(),
                                match_value: Some(strategy_to_bw(u.match_strategy)),
                            })
                            .collect(),
                        totp: data.totp_uri.clone(),
                        password_revision_date: data.password_revision_date.map(|d| d.to_string()),
                        fido2_credentials: data
                            .fido2_credentials
                            .as_ref()
                            .map(|list| list.iter().map(passkey_data_to_bw_export).collect()),
                    }),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                CipherKind::SecureNote => (
                    None,
                    Some(BwExportSecureNote { r#type: 0 }),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                CipherKind::Card(data) => (
                    None,
                    None,
                    Some(BwExportCard {
                        cardholder_name: data.cardholder_name.clone(),
                        brand: data.brand.clone(),
                        number: data.number.clone(),
                        exp_month: data.exp_month.clone(),
                        exp_year: data.exp_year.clone(),
                        code: data.code.clone(),
                    }),
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
                CipherKind::Identity(data) => (
                    None,
                    None,
                    None,
                    Some(BwExportIdentity {
                        title: data.title.clone(),
                        first_name: data.first_name.clone(),
                        middle_name: data.middle_name.clone(),
                        last_name: data.last_name.clone(),
                        username: data.username.clone(),
                        company: data.company.clone(),
                        email: data.email.clone(),
                        phone: data.phone.clone(),
                        address1: data.address1.clone(),
                        address2: data.address2.clone(),
                        address3: data.address3.clone(),
                        city: data.city.clone(),
                        state: data.state.clone(),
                        postal_code: data.postal_code.clone(),
                        country: data.country.clone(),
                        ssn: data.ssn.clone(),
                        passport_number: data.passport_number.clone(),
                        license_number: data.license_number.clone(),
                    }),
                    None,
                    None,
                    None,
                    None,
                ),
                CipherKind::SshKey(data) => (
                    None,
                    None,
                    None,
                    None,
                    Some(BwExportSshKey {
                        private_key: data.private_key.clone(),
                        public_key: data.public_key.clone(),
                        key_fingerprint: data.key_fingerprint.clone(),
                    }),
                    None,
                    None,
                    None,
                ),
                CipherKind::BankAccount(data) => {
                    (None, None, None, None, None, Some(data.clone()), None, None)
                }
                CipherKind::DriversLicense(data) => {
                    (None, None, None, None, None, None, Some(data.clone()), None)
                }
                CipherKind::Passport(data) => {
                    (None, None, None, None, None, None, None, Some(data.clone()))
                }
                CipherKind::SigningKey(data) => {
                    // Deliberately lossy toward Bitwarden's schema: derived
                    // metadata (subject, issuer, expiry, fingerprint) and
                    // key_format have no BW note equivalent and the daemon
                    // recomputes the derived set from the chain anyway.
                    if data.private_key.is_some() {
                        signing_fields.push(BwExportField {
                            name: "private_key".into(),
                            value: data.private_key.clone(),
                            r#type: 1,
                        });
                    }
                    if data.passphrase.is_some() {
                        signing_fields.push(BwExportField {
                            name: "key_passphrase".into(),
                            value: data.passphrase.clone(),
                            r#type: 1,
                        });
                    }
                    for cert in &data.certificates {
                        signing_fields.push(BwExportField {
                            name: "certificate".into(),
                            value: Some(cert.clone()),
                            r#type: 0,
                        });
                    }
                    if let Some(pk) = &data.public_key {
                        signing_fields.push(BwExportField {
                            name: "public_key".into(),
                            value: Some(pk.clone()),
                            r#type: 0,
                        });
                    }
                    (
                        None,
                        Some(BwExportSecureNote { r#type: 0 }),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                }
            };

        let fields: Vec<BwExportField> = cipher
            .custom_fields
            .iter()
            .map(|f| BwExportField {
                name: f.name.clone(),
                value: Some(f.value.clone()),
                r#type: field_type_to_bw(&f.field_type),
            })
            .chain(signing_fields)
            .collect();

        let history: Vec<BwExportHistoryEntry> = cipher
            .password_history
            .iter()
            .map(|h| BwExportHistoryEntry {
                password: h.password.clone(),
                last_used_date: h.last_used_date.to_string(),
            })
            .collect();

        items.push(BwExportItem {
            id: cipher.id.to_string(),
            name: cipher.name.clone(),
            r#type: bw_type,
            folder_id: cipher.folder_id.map(|id| id.to_string()),
            favorite: cipher.favorite,
            notes: cipher.notes.clone(),
            login,
            secure_note,
            card,
            identity,
            ssh_key,
            bank_account,
            drivers_license,
            passport,
            fields,
            password_history: history,
        });
    }

    let export = BwExportJson {
        encrypted: false,
        folders: bw_folders,
        items,
    };

    serde_json::to_string_pretty(&export).map_err(|e| format!("Serialization error: {e}"))
}

/// Export ciphers as BW-compatible CSV (logins only).
/// BL0128: neutralize spreadsheet formula triggers. A cell whose first
/// character is `=`, `+`, `-`, `@`, tab, or CR evaluates as a formula or
/// control sequence when the export opens in a spreadsheet, so such
/// cells gain a leading `'` (the standard OWASP mitigation). The CSV is
/// a viewing format; the JSON export stays byte-faithful for re-import.
fn csv_safe_cell(value: &str) -> String {
    if value
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n'))
    {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

pub fn export_bw_csv(ciphers: &[Cipher]) -> Result<String, String> {
    let mut wtr = csv::Writer::from_writer(Vec::new());

    // Write header
    wtr.write_record([
        "type",
        "name",
        "notes",
        "login_uri",
        "login_username",
        "login_password",
        "login_totp",
    ])
    .map_err(|e| format!("CSV write error: {e}"))?;

    for cipher in ciphers {
        match &cipher.kind {
            CipherKind::Login(data) => {
                let uri = data.uris.first().map(|u| u.uri.as_str()).unwrap_or("");
                wtr.write_record([
                    "1",
                    &csv_safe_cell(&cipher.name),
                    &csv_safe_cell(cipher.notes.as_deref().unwrap_or("")),
                    &csv_safe_cell(uri),
                    &csv_safe_cell(data.username.as_deref().unwrap_or("")),
                    &csv_safe_cell(data.password.as_deref().unwrap_or("")),
                    &csv_safe_cell(data.totp_uri.as_deref().unwrap_or("")),
                ])
                .map_err(|e| format!("CSV write error: {e}"))?;
            }
            CipherKind::SecureNote => {
                wtr.write_record([
                    "2",
                    &csv_safe_cell(&cipher.name),
                    &csv_safe_cell(cipher.notes.as_deref().unwrap_or("")),
                    "",
                    "",
                    "",
                    "",
                ])
                .map_err(|e| format!("CSV write error: {e}"))?;
            }
            _ => {} // Skip non-login/non-note types in CSV
        }
    }

    let bytes = wtr
        .into_inner()
        .map_err(|e| format!("CSV flush error: {e}"))?;
    String::from_utf8(bytes).map_err(|e| format!("UTF-8 error: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_cipher(id: &str, name: &str, kind: CipherKind) -> Cipher {
        Cipher {
            id: uuid::Uuid::parse_str(id).unwrap(),
            name: name.to_string(),
            folder_id: None,
            kind,
            favorite: false,
            notes: None,
            custom_fields: vec![],
            key_epoch: 1,
            update_seq: 1,
            tier: Tier::Xs,
            created_at: 1000,
            updated_at: 2000,
            password_history: vec![],
            reprompt: false,
            attachments: vec![],
            archived: false,
            tags: vec![],
        }
    }

    #[test]
    fn bw_csv_neutralizes_formula_leading_cells_bl0128() {
        let ciphers = vec![make_cipher(
            "00000000-0000-0000-0000-000000000003",
            "=HYPERLINK(\"https://evil.example\")",
            CipherKind::Login(LoginData {
                username: Some("+15551234567".into()),
                password: Some("- LeadingDashPass".into()),
                uris: vec![LoginUri::new("https://example.com".into())],
                totp_uri: None,
                autofill_on_page_load: false,
                password_revision_date: None,
                fido2_credentials: None,
                favicon: None,
            }),
        )];
        let csv = export_bw_csv(&ciphers).unwrap();
        let row = csv.lines().nth(1).unwrap();
        assert!(row.contains("'=HYPERLINK"), "name neutralized: {row}");
        assert!(row.contains("'+15551234567"), "username neutralized");
        assert!(row.contains("'- LeadingDashPass"), "password neutralized");
        assert!(row.contains("https://example.com"), "plain uri untouched");
    }

    #[test]
    fn signing_key_exports_as_note_with_hidden_fields() {
        let cipher = make_cipher(
            "00000000-0000-0000-0000-000000000009",
            "Release Key",
            CipherKind::SigningKey(crate::types::SigningKeyData {
                private_key: Some("MINISIGN-KEY".into()),
                passphrase: Some("key-pass".into()),
                public_key: Some("RWQ".into()),
                certificates: vec!["PEMCERT".into()],
                key_format: crate::types::KeyFormat::Base64,
                expires_at: Some(1900000000),
                issuer: None,
                subject: None,
                fingerprint: None,
            }),
        );
        let json = export_bw_json(&[cipher], &[]).unwrap();
        assert!(json.contains("\"type\": 2"), "note type: {json}");
        assert!(json.contains("\"name\": \"private_key\""));
        assert!(json.contains("MINISIGN-KEY"));
        assert!(json.contains("\"name\": \"key_passphrase\""));
        assert!(json.contains("PEMCERT"));
    }

    #[test]
    fn export_bw_json_round_trip() {
        let ciphers = vec![
            make_cipher(
                "00000000-0000-0000-0000-000000000001",
                "GitHub",
                CipherKind::Login(LoginData {
                    username: Some("user@test.com".into()),
                    password: Some("s3cret!".into()),
                    uris: vec![LoginUri::new("https://github.com".into())],
                    totp_uri: None,
                    autofill_on_page_load: false,
                    password_revision_date: None,
                    fido2_credentials: None,
                    favicon: None,
                }),
            ),
            make_cipher(
                "00000000-0000-0000-0000-000000000002",
                "My Note",
                CipherKind::SecureNote,
            ),
        ];

        let json = export_bw_json(&ciphers, &[]).unwrap();

        // Verify it parses back
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["encrypted"], false);
        assert_eq!(parsed["items"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["items"][0]["type"], 1);
        assert_eq!(parsed["items"][0]["login"]["username"], "user@test.com");
        assert_eq!(parsed["items"][1]["type"], 2);
    }

    #[test]
    fn export_bw_csv_logins_only() {
        let ciphers = vec![
            make_cipher(
                "00000000-0000-0000-0000-000000000001",
                "GitHub",
                CipherKind::Login(LoginData {
                    username: Some("user".into()),
                    password: Some("pass".into()),
                    uris: vec![LoginUri::new("https://github.com".into())],
                    totp_uri: Default::default(),
                    autofill_on_page_load: Default::default(),
                    password_revision_date: Default::default(),
                    favicon: Default::default(),
                    fido2_credentials: Default::default(),
                }),
            ),
            make_cipher(
                "00000000-0000-0000-0000-000000000002",
                "Card",
                CipherKind::Card(CardData::default()),
            ),
        ];

        let csv = export_bw_csv(&ciphers).unwrap();
        // Card should be skipped in CSV
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines.len(), 2); // header + 1 login
        assert!(lines[1].contains("GitHub"));
    }

    #[test]
    fn export_bw_json_with_folders_and_history() {
        let folder_id = uuid::Uuid::parse_str("10000000-0000-0000-0000-000000000001").unwrap();
        let mut cipher = make_cipher(
            "00000000-0000-0000-0000-000000000001",
            "Site",
            CipherKind::Login(LoginData {
                username: Some("u".into()),
                password: Some("new_pass".into()),
                uris: vec![],
                totp_uri: Default::default(),
                autofill_on_page_load: Default::default(),
                password_revision_date: Default::default(),
                favicon: Default::default(),
                fido2_credentials: Default::default(),
            }),
        );
        cipher.folder_id = Some(folder_id);
        cipher.password_history = vec![PasswordHistoryEntry {
            password: "old_pass".into(),
            last_used_date: 1700000000,
        }];

        let folders = vec![(folder_id, "Work".to_string())];
        let json = export_bw_json(&[cipher], &folders).unwrap();

        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["folders"][0]["name"], "Work");
        assert_eq!(parsed["items"][0]["folderId"], folder_id.to_string());
        assert_eq!(
            parsed["items"][0]["passwordHistory"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            parsed["items"][0]["passwordHistory"][0]["password"],
            "old_pass"
        );
    }
}
