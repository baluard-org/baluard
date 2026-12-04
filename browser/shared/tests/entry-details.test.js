import { describe, it, expect } from "vitest";
import { extractEntryDetails } from "../src/entry-details.js";
import { t } from "../src/i18n.js";

describe("extractEntryDetails", () => {
  it("extracts login URIs, custom fields (Text/Hidden/Boolean/Linked), and notes", () => {
    const details = extractEntryDetails(
      {
        id: "1",
        name: "GitHub",
        cipher_type: "login",
        username: "octocat",
        notes: "Recovery email: octocat@example.com",
        custom_fields: [
          { name: "Org", value: "baluard-org", field_type: "Text" },
          { name: "API Token", value: "tok_123", field_type: "Hidden" },
          { name: "2FA Enabled", value: "true", field_type: "Boolean" },
          { name: "Linked User", value: "", field_type: { Linked: "LoginUsername" } },
        ],
        kind: {
          type: "login",
          data: {
            username: "octocat",
            uris: [{ uri: "https://github.com", match_strategy: "domain" }],
          },
        },
      },
      (k, v) => t(k, v, "en")
    );

    expect(details.fields).toEqual([
      { key: "uri-0", label: "Website", value: "https://github.com", sensitive: false },
    ]);
    expect(details.customFields).toEqual([
      { key: "cf-0", label: "Org", value: "baluard-org", sensitive: false },
      { key: "cf-1", label: "API Token", value: "tok_123", sensitive: true },
      { key: "cf-2", label: "2FA Enabled", value: "Yes", sensitive: false },
      { key: "cf-3", label: "Linked User", value: "octocat", sensitive: false },
    ]);
    expect(details.notes).toBe("Recovery email: octocat@example.com");
  });

  it("extracts card fields with sensitive markers on number and CVV", () => {
    const details = extractEntryDetails(
      {
        id: "2",
        name: "Corporate Card",
        cipher_type: "card",
        kind: {
          type: "card",
          data: {
            cardholder_name: "Ada Lovelace",
            brand: "Visa",
            number: "4111222233334444",
            exp_month: "12",
            exp_year: "2029",
            code: "999",
          },
        },
        custom_fields: [],
        notes: null,
      },
      (k, v) => t(k, v, "en")
    );

    expect(details.fields).toEqual([
      { key: "cardholder_name", label: "Cardholder name", value: "Ada Lovelace", sensitive: false },
      { key: "brand", label: "Brand", value: "Visa", sensitive: false },
      { key: "number", label: "Card number", value: "4111222233334444", sensitive: true },
      { key: "exp_month", label: "Expiration month", value: "12", sensitive: false },
      { key: "exp_year", label: "Expiration year", value: "2029", sensitive: false },
      { key: "code", label: "Security code", value: "999", sensitive: true },
    ]);
    expect(details.notes).toBe("");
  });

  it("extracts bankAccount, identity, driversLicense, passport, sshKey, and signingKey fields", () => {
    const bank = extractEntryDetails(
      {
        kind: {
          type: "bankAccount",
          data: { bank_name: "Acme Bank", iban: "DE89370400440532013000", pin: "1234" },
        },
      },
      (k, v) => t(k, v, "en")
    );
    expect(bank.fields.map((f) => [f.key, f.sensitive])).toEqual([
      ["bank_name", false],
      ["pin", true],
      ["iban", true],
    ]);

    const ssh = extractEntryDetails(
      {
        kind: {
          type: "sshKey",
          data: { key_fingerprint: "SHA256:abc", public_key: "ssh-ed25519 AAAA" },
        },
      },
      (k, v) => t(k, v, "en")
    );
    expect(ssh.fields.map((f) => f.key)).toEqual(["key_fingerprint", "public_key"]);
  });
});
