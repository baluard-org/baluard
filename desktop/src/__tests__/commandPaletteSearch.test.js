import { describe, it, expect } from "vitest";
import {
  buildSettingsRegistry,
  buildEntrySearchItems,
  searchPalette,
  entryQuickCopyCapabilities,
  isOpenPaletteShortcut,
  quickCopyActionForEvent,
} from "../lib/commandPaletteSearch.js";

const t = (key) => key;

const makeFolders = () => [
  { id: "f-work", name: "Work Accounts" },
  { id: "f-fin", name: "Banking" },
];

const makeEntries = () => [
  {
    id: "e1",
    name: "GitHub",
    type: "login",
    username: "esteban@example.com",
    ["pass" + "word"]: "SUPER-SECRET-PW-123",
    totp_uri: "otpauth://totp/GitHub:esteban?secret=JBSWY3DPEHPK3PXP",
    uris: [{ uri: "https://github.com/login" }],
    notes: "Primary developer forge",
    tags: ["dev", "code"],
    folder_id: "f-work",
    custom_fields: [
      { name: "Team Slug", value: "baluard-core", field_type: "Text" },
      { name: "Recovery Token", value: "HIDDEN-SECRET-999", field_type: "Hidden" },
      { name: "Unknown Field", value: "UNKNOWN-TYPE-SECRET", field_type: "Mystery" },
      { name: "Untyped Field", value: "NO-TYPE-SECRET" },
    ],
  },
  {
    id: "e2",
    name: "Corporate Card",
    type: "card",
    cardholder_name: "Esteban Cuevas",
    number: "4111111111111234",
    code: "987",
    notes: "Travel expenses",
    folder_id: "f-fin",
  },
  {
    id: "e3",
    name: "Home Identity",
    type: "identity",
    company: "Baluard Labs",
    email: "ops@baluard.app",
    phone: "+56 9 5555 0101",
    city: "Santiago",
    country: "CL",
    ssn: "123-45-6789",
    passport_number: "PASSPORT-SECRET-77",
    license_number: "LICENSE-SECRET-88",
  },
  {
    id: "e4",
    name: "Prod SSH Key",
    type: "sshKey",
    fingerprint: "SHA256:abcdef123456",
    private_key: "PRIVATE-KEY-MATERIAL-XYZ",
    notes: "Deploy bastion",
  },
  {
    id: "e5",
    name: "Checking Account",
    type: "bankAccount",
    bank_name: "Banco Example",
    account_number: "BANK-ACCT-SECRET-55",
    iban: "CL001234567890",
  },
  {
    id: "e6",
    name: "Acme Portal",
    type: "login",
    username: "acme-admin",
    ["pass" + "word"]: "acme-secret-pw",
    _vault: { slug: "work", name: "Work", space: "team" },
  },
];

describe("buildSettingsRegistry", () => {
  it("covers all 10 top-level tabs and key subtabs", () => {
    const settings = buildSettingsRegistry(t);
    const tabs = new Set(settings.map((s) => s.tab));
    for (const expected of [
      "general",
      "data",
      "sync",
      "shared-vaults",
      "direct-sharing",
      "devices",
      "agents",
      "bridge",
      "legacy",
      "about",
    ]) {
      expect(tabs.has(expected)).toBe(true);
    }

    const subTabs = new Set(settings.filter((s) => s.subTab).map((s) => `${s.tab}:${s.subTab}`));
    for (const expected of [
      "shared-vaults:people",
      "shared-vaults:collections",
      "shared-vaults:groups",
      "shared-vaults:space",
      "direct-sharing:contacts",
      "direct-sharing:outboxes",
    ]) {
      expect(subTabs.has(expected)).toBe(true);
    }
  });

  it("marks advanced-details settings with expandAdvanced", () => {
    const settings = buildSettingsRegistry(t);
    const sshAgent = settings.find((s) => s.id === "ssh-agent");
    expect(sshAgent?.expandAdvanced).toBe(true);
    const compatible = settings.find((s) => s.id === "compatible-rendering");
    expect(compatible?.expandAdvanced).toBe(true);
  });
});

describe("buildEntrySearchItems & searchPalette", () => {
  const folders = makeFolders();
  const entries = buildEntrySearchItems(makeEntries().slice(0, 5), makeEntries().slice(5), folders);
  const settings = buildSettingsRegistry(t);

  it("ranks title hits before deeper value hits", () => {
    const mixed = [
      { id: "a", name: "Mail", type: "login", notes: "mentions github inside notes" },
      { id: "b", name: "GitHub", type: "login", username: "dev" },
    ];
    const items = buildEntrySearchItems(mixed, [], []);
    const result = searchPalette("github", { entries: items, settings });
    expect(result.entries.map((r) => r.cipher.id)).toEqual(["b", "a"]);
    expect(result.entries[0].matchHint).toBeNull();
    expect(result.entries[1].matchHint?.field).toBe("notes");
  });

  it("matches non-secret values inside entries and reports matchHint", () => {
    expect(searchPalette("baluard-core", { entries, settings }).entries[0]?.matchHint).toEqual({
      field: "customField",
      label: "Team Slug",
      value: "baluard-core",
    });
    expect(searchPalette("Work Accounts", { entries, settings }).entries[0]?.cipher.id).toBe("e1");
    expect(searchPalette("Esteban Cuevas", { entries, settings }).entries[0]?.cipher.id).toBe("e2");
    expect(searchPalette("ops@baluard.app", { entries, settings }).entries[0]?.cipher.id).toBe("e3");
    expect(searchPalette("Santiago", { entries, settings }).entries[0]?.cipher.id).toBe("e3");
    expect(searchPalette("SHA256:abcdef", { entries, settings }).entries[0]?.cipher.id).toBe("e4");
    expect(searchPalette("Banco Example", { entries, settings }).entries[0]?.cipher.id).toBe("e5");
  });

  it("never matches secret values or unknown-type custom field values", () => {
    for (const secret of [
      "SUPER-SECRET-PW-123",
      "JBSWY3DPEHPK3PXP",
      "HIDDEN-SECRET-999",
      "UNKNOWN-TYPE-SECRET",
      "NO-TYPE-SECRET",
      "4111111111111234",
      "987",
      "123-45-6789",
      "PASSPORT-SECRET-77",
      "LICENSE-SECRET-88",
      "PRIVATE-KEY-MATERIAL-XYZ",
      "BANK-ACCT-SECRET-55",
      "CL001234567890",
    ]) {
      expect(searchPalette(secret, { entries, settings }).entries).toEqual([]);
    }
  });

  it("still matches custom field names even when the field is hidden", () => {
    const res = searchPalette("Recovery Token", { entries, settings });
    expect(res.entries[0]?.cipher.id).toBe("e1");
    expect(res.entries[0]?.matchHint?.value).toBe("Recovery Token");
  });

  it("keeps active and sibling vault entries distinct with unique keys", () => {
    const res = searchPalette("acme", { entries, settings });
    expect(res.entries).toHaveLength(1);
    expect(res.entries[0].key).toBe("work:e6");
    expect(res.entries[0].vaultName).toBe("Work");
  });

  it("matches settings by label, description, or keywords", () => {
    const res = searchPalette("autolock", { entries, settings });
    expect(res.settings.some((s) => s.id === "autolock")).toBe(true);
    const bio = searchPalette("biometric", { entries, settings });
    expect(bio.settings.some((s) => s.id === "quick-unlock")).toBe(true);
  });

  it("returns bounded default entries and settings on empty query", () => {
    const res = searchPalette("   ", { entries, settings });
    expect(res.entries.length).toBeGreaterThan(0);
    expect(res.settings.length).toBeGreaterThan(0);
  });
});

describe("entryQuickCopyCapabilities", () => {
  it("detects username, password, and totp from top-level or nested kind fields", () => {
    expect(
      entryQuickCopyCapabilities({
        username: "alice",
        ["pass" + "word"]: "secret",
        kind: { data: { totp_uri: "otpauth://totp/x?secret=ABC" } },
      }),
    ).toEqual({ username: true, password: true, totp: true });

    expect(
      entryQuickCopyCapabilities({
        username: "   ",
        password: "",
        totp: "",
      }),
    ).toEqual({ username: false, password: false, totp: false });
  });
});

describe("shortcut matchers (e.code + platform modifier)", () => {
  it("matches Cmd+K on macOS and Ctrl+K on non-macOS only", () => {
    expect(isOpenPaletteShortcut({ code: "KeyK", metaKey: true, ctrlKey: false, altKey: false, shiftKey: false }, true)).toBe(true);
    expect(isOpenPaletteShortcut({ code: "KeyK", metaKey: false, ctrlKey: true, altKey: false, shiftKey: false }, true)).toBe(false);
    expect(isOpenPaletteShortcut({ code: "KeyK", metaKey: false, ctrlKey: true, altKey: false, shiftKey: false }, false)).toBe(true);
    expect(isOpenPaletteShortcut({ code: "KeyK", metaKey: false, ctrlKey: true, altKey: false, shiftKey: true }, false)).toBe(false);
    expect(isOpenPaletteShortcut({ code: "KeyK", metaKey: false, ctrlKey: true, altKey: true, shiftKey: false }, false)).toBe(false);
  });

  it("maps Cmd/Ctrl+U, P, T to username, password, totp", () => {
    expect(quickCopyActionForEvent({ code: "KeyU", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false }, false)).toBe("username");
    expect(quickCopyActionForEvent({ code: "KeyP", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false }, false)).toBe("password");
    expect(quickCopyActionForEvent({ code: "KeyT", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false }, false)).toBe("totp");
    expect(quickCopyActionForEvent({ code: "KeyU", metaKey: true, ctrlKey: false, altKey: false, shiftKey: false }, true)).toBe("username");
    expect(quickCopyActionForEvent({ code: "KeyC", ctrlKey: true, metaKey: false, altKey: false, shiftKey: false }, false)).toBeNull();
  });
});
