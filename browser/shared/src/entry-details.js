const LINKED_FIELD_RESOLVERS = {
  LoginUsername: { key: "username", sensitive: false },
  LoginPassword: { key: "password", sensitive: true },
  CardCardholderName: { key: "cardholder_name", sensitive: false },
  CardNumber: { key: "number", sensitive: true },
  CardExpMonth: { key: "exp_month", sensitive: false },
  CardExpYear: { key: "exp_year", sensitive: false },
  CardCvv: { key: "code", sensitive: true },
  IdentityTitle: { key: "title", sensitive: false },
  IdentityFirstName: { key: "first_name", sensitive: false },
  IdentityMiddleName: { key: "middle_name", sensitive: false },
  IdentityLastName: { key: "last_name", sensitive: false },
  IdentityUsername: { key: "username", sensitive: false },
  IdentityCompany: { key: "company", sensitive: false },
  IdentityEmail: { key: "email", sensitive: false },
  IdentityPhone: { key: "phone", sensitive: false },
  IdentityAddress1: { key: "address1", sensitive: false },
  IdentityAddress2: { key: "address2", sensitive: false },
  IdentityAddress3: { key: "address3", sensitive: false },
  IdentityCity: { key: "city", sensitive: false },
  IdentityState: { key: "state", sensitive: false },
  IdentityPostalCode: { key: "postal_code", sensitive: false },
  IdentityCountry: { key: "country", sensitive: false },
  BankAccountBankName: { key: "bank_name", sensitive: false },
  BankAccountNameOnAccount: { key: "name_on_account", sensitive: false },
  BankAccountAccountType: { key: "account_type", sensitive: false },
  BankAccountAccountNumber: { key: "account_number", sensitive: true },
  BankAccountRoutingNumber: { key: "routing_number", sensitive: true },
  BankAccountBranchNumber: { key: "branch_number", sensitive: false },
  BankAccountPin: { key: "pin", sensitive: true },
  BankAccountSwiftCode: { key: "swift_code", sensitive: false },
  BankAccountIban: { key: "iban", sensitive: true },
  BankAccountBankContactPhone: { key: "bank_contact_phone", sensitive: false },
  DriversLicenseFirstName: { key: "first_name", sensitive: false },
  DriversLicenseMiddleName: { key: "middle_name", sensitive: false },
  DriversLicenseLastName: { key: "last_name", sensitive: false },
  DriversLicenseDateOfBirth: { key: "date_of_birth", sensitive: false },
  DriversLicenseLicenseNumber: { key: "license_number", sensitive: true },
  DriversLicenseIssuingCountry: { key: "issuing_country", sensitive: false },
  DriversLicenseIssuingState: { key: "issuing_state", sensitive: false },
  DriversLicenseIssueDate: { key: "issue_date", sensitive: false },
  DriversLicenseExpirationDate: { key: "expiration_date", sensitive: false },
  DriversLicenseIssuingAuthority: { key: "issuing_authority", sensitive: false },
  DriversLicenseLicenseClass: { key: "license_class", sensitive: false },
  PassportSurname: { key: "surname", sensitive: false },
  PassportGivenName: { key: "given_name", sensitive: false },
  PassportDateOfBirth: { key: "date_of_birth", sensitive: false },
  PassportSex: { key: "sex", sensitive: false },
  PassportBirthPlace: { key: "birth_place", sensitive: false },
  PassportNationality: { key: "nationality", sensitive: false },
  PassportIssuingCountry: { key: "issuing_country", sensitive: false },
  PassportPassportNumber: { key: "passport_number", sensitive: true },
  PassportPassportType: { key: "passport_type", sensitive: false },
  PassportNationalIdNumber: { key: "national_identification_number", sensitive: true },
  PassportIssuingAuthority: { key: "issuing_authority", sensitive: false },
  PassportIssueDate: { key: "issue_date", sensitive: false },
  PassportExpirationDate: { key: "expiration_date", sensitive: false },
};

const KIND_FIELDS = {
  card: [
    ["cardholder_name", "fieldCardholderName", false],
    ["brand", "fieldBrand", false],
    ["number", "fieldCardNumber", true],
    ["exp_month", "fieldExpMonth", false],
    ["exp_year", "fieldExpYear", false],
    ["code", "fieldCvv", true],
  ],
  identity: [
    ["title", "fieldTitle", false],
    ["first_name", "fieldFirstName", false],
    ["middle_name", "fieldMiddleName", false],
    ["last_name", "fieldLastName", false],
    ["username", "fieldUsername", false],
    ["company", "fieldCompany", false],
    ["email", "fieldEmail", false],
    ["phone", "fieldPhone", false],
    ["address1", "fieldAddress1", false],
    ["address2", "fieldAddress2", false],
    ["address3", "fieldAddress3", false],
    ["city", "fieldCity", false],
    ["state", "fieldState", false],
    ["postal_code", "fieldPostalCode", false],
    ["country", "fieldCountry", false],
    ["ssn", "fieldSsn", true],
    ["passport_number", "fieldPassportNumber", true],
    ["license_number", "fieldLicenseNumber", true],
  ],
  bankAccount: [
    ["bank_name", "fieldBankName", false],
    ["name_on_account", "fieldNameOnAccount", false],
    ["account_type", "fieldAccountType", false],
    ["account_number", "fieldAccountNumber", true],
    ["routing_number", "fieldRoutingNumber", true],
    ["branch_number", "fieldBranchNumber", false],
    ["pin", "fieldPin", true],
    ["swift_code", "fieldSwiftCode", false],
    ["iban", "fieldIban", true],
    ["bank_contact_phone", "fieldBankPhone", false],
  ],
  driversLicense: [
    ["first_name", "fieldFirstName", false],
    ["middle_name", "fieldMiddleName", false],
    ["last_name", "fieldLastName", false],
    ["date_of_birth", "fieldDateOfBirth", false],
    ["license_number", "fieldLicenseNumber", true],
    ["issuing_country", "fieldIssuingCountry", false],
    ["issuing_state", "fieldIssuingState", false],
    ["issue_date", "fieldIssueDate", false],
    ["expiration_date", "fieldExpirationDate", false],
    ["issuing_authority", "fieldIssuingAuthority", false],
    ["license_class", "fieldLicenseClass", false],
  ],
  passport: [
    ["surname", "fieldSurname", false],
    ["given_name", "fieldGivenName", false],
    ["date_of_birth", "fieldDateOfBirth", false],
    ["sex", "fieldSex", false],
    ["birth_place", "fieldBirthPlace", false],
    ["nationality", "fieldNationality", false],
    ["issuing_country", "fieldIssuingCountry", false],
    ["passport_number", "fieldPassportNumber", true],
    ["passport_type", "fieldPassportType", false],
    ["national_identification_number", "fieldNationalId", true],
    ["issuing_authority", "fieldIssuingAuthority", false],
    ["issue_date", "fieldIssueDate", false],
    ["expiration_date", "fieldExpirationDate", false],
  ],
  sshKey: [
    ["key_fingerprint", "fieldFingerprint", false],
    ["public_key", "fieldPublicKey", false],
    ["private_key", "fieldPrivateKey", true],
  ],
  signingKey: [
    ["key_format", "fieldKeyFormat", false],
    ["issuer", "fieldIssuer", false],
    ["subject", "fieldSubject", false],
    ["fingerprint", "fieldFingerprint", false],
    ["public_key", "fieldPublicKey", false],
    ["private_key", "fieldPrivateKey", true],
    ["passphrase", "fieldPassphrase", true],
  ],
};

function nonEmpty(val) {
  if (val === null || val === undefined) return "";
  const s = String(val);
  return s.trim() ? s : "";
}

export function extractEntryDetails(cred, t = (k) => k) {
  if (!cred || typeof cred !== "object") {
    return { fields: [], customFields: [], notes: "" };
  }

  const kindType = cred.kind?.type || cred.cipher_type || cred.type || "login";
  const data = (cred.kind && typeof cred.kind.data === "object" && cred.kind.data) || {};
  const fields = [];

  if (kindType === "login") {
    const uris = Array.isArray(data.uris) ? data.uris : [];
    uris.forEach((u, idx) => {
      const uri = nonEmpty(typeof u === "string" ? u : u?.uri);
      if (uri) {
        fields.push({
          key: `uri-${idx}`,
          label: uris.length > 1 ? `${t("fieldWebsite")} ${idx + 1}` : t("fieldWebsite"),
          value: uri,
          sensitive: false,
        });
      }
    });
  } else {
    const spec = KIND_FIELDS[kindType] || [];
    for (const [prop, labelKey, sensitive] of spec) {
      const val = nonEmpty(data[prop]);
      if (val) {
        fields.push({
          key: prop,
          label: t(labelKey),
          value: val,
          sensitive,
        });
      }
    }
  }

  const rawCustom = Array.isArray(cred.custom_fields) ? cred.custom_fields : [];
  const customFields = [];
  rawCustom.forEach((cf, idx) => {
    if (!cf || typeof cf !== "object") return;
    const label = nonEmpty(cf.name) || `${t("customFieldFallback")} ${idx + 1}`;
    const ft = cf.field_type;
    let value = nonEmpty(cf.value);
    let sensitive = ft === "Hidden";

    if (ft && typeof ft === "object" && ft.Linked) {
      const spec = LINKED_FIELD_RESOLVERS[ft.Linked];
      if (spec) {
        const resolved = nonEmpty(data[spec.key] ?? cred[spec.key]);
        if (resolved) value = resolved;
        if (spec.sensitive) sensitive = true;
      }
    } else if (ft === "Boolean") {
      const lower = value.toLowerCase();
      if (lower === "true" || lower === "1" || lower === "yes") value = t("yes");
      else if (lower === "false" || lower === "0" || lower === "no") value = t("no");
    }

    if (value) {
      customFields.push({
        key: `cf-${idx}`,
        label,
        value,
        sensitive,
      });
    }
  });

  const notes = typeof cred.notes === "string" && cred.notes.trim() ? cred.notes : "";
  return { fields, customFields, notes };
}
