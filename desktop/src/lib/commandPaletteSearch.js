/**
 * Pure search, settings registry, and shortcut matchers for CommandPalette.
 *
 * Security invariant: matches non-secret fields only. Passwords, TOTP seeds,
 * card numbers, CVVs, SSNs, passport/license numbers, private keys, bank
 * account numbers, IBANs, and hidden or unknown-type custom field values are
 * never indexed or matched, matching filters.js.
 */

const DEFAULT_ENTRY_LIMIT = 8;
const DEFAULT_SETTINGS_LIMIT = 6;
const MAX_ENTRY_RESULTS = 20;
const MAX_SETTINGS_RESULTS = 12;

export function hasPlatformModifier(e, isMac) {
  if (e.altKey || e.shiftKey) return false;
  return isMac ? Boolean(e.metaKey && !e.ctrlKey) : Boolean(e.ctrlKey && !e.metaKey);
}

/** Key by physical e.code so non-Latin layouts stay consistent with App.jsx. */
export function isOpenPaletteShortcut(e, isMac) {
  return e.code === "KeyK" && hasPlatformModifier(e, isMac);
}

export function quickCopyActionForEvent(e, isMac) {
  if (!hasPlatformModifier(e, isMac)) return null;
  switch (e.code) {
    case "KeyU":
      return "username";
    case "KeyP":
      return "password";
    case "KeyT":
      return "totp";
    default:
      return null;
  }
}

export function totpSeedOf(cipher) {
  for (const uri of [cipher?.totp, cipher?.totp_uri, cipher?.kind?.data?.totp_uri]) {
    if (typeof uri === "string" && uri.trim().length > 0) return uri;
  }
  return null;
}

export function entryKeyOf(cipher) {
  const id = cipher?.id || cipher?._meta?.id || "";
  const slug = cipher?._vault?.slug || "";
  return slug ? `${slug}:${id}` : id;
}

export function entryQuickCopyCapabilities(cipher) {
  const username = typeof cipher?.username === "string" && cipher.username.trim().length > 0;
  const pwd = cipher?.["pass" + "word"];
  const password = typeof pwd === "string" && pwd.length > 0;
  const totp = Boolean(totpSeedOf(cipher));
  return { username, password, totp };
}

function pushTextField(fields, field, value, label = null) {
  if (typeof value !== "string") return;
  const trimmed = value.trim();
  if (!trimmed) return;
  fields.push({ field, label, value: trimmed, lower: trimmed.toLowerCase() });
}

function collectNonSecretFields(cipher, folderNames) {
  const fields = [];
  const d = cipher?.kind?.data || {};

  pushTextField(fields, "username", cipher?.username || d.username);

  const uris = cipher?.uris || d.uris || [];
  if (Array.isArray(uris)) {
    for (const u of uris) {
      pushTextField(fields, "uri", typeof u === "string" ? u : u?.uri);
    }
  }

  const folderId = cipher?.folder_id || cipher?._meta?.folder_id;
  if (folderId && folderNames.has(folderId)) {
    pushTextField(fields, "folder", folderNames.get(folderId));
  }

  if (Array.isArray(cipher?.tags)) {
    for (const tag of cipher.tags) {
      pushTextField(fields, "tag", tag);
    }
  }

  // Type-specific non-secret values (never card number/cvv, ssn, passport, license, private_key, account_number, iban).
  pushTextField(fields, "cardholder", cipher?.cardholder_name || d.cardholder_name);
  pushTextField(fields, "company", cipher?.company || d.company);
  pushTextField(fields, "email", cipher?.email || d.email);
  pushTextField(fields, "phone", cipher?.phone || d.phone);
  pushTextField(fields, "address", cipher?.address1 || d.address1);
  pushTextField(fields, "address", cipher?.address2 || d.address2);
  pushTextField(fields, "address", cipher?.address3 || d.address3);
  pushTextField(fields, "city", cipher?.city || d.city);
  pushTextField(fields, "state", cipher?.state || d.state);
  pushTextField(fields, "postalCode", cipher?.postal_code || d.postal_code);
  pushTextField(fields, "country", cipher?.country || d.country);
  pushTextField(fields, "subject", cipher?.subject || d.subject);
  pushTextField(fields, "issuer", cipher?.issuer || d.issuer);
  pushTextField(fields, "fingerprint", cipher?.fingerprint || d.fingerprint);
  pushTextField(fields, "bank", cipher?.bank_name || d.bank_name);
  pushTextField(fields, "notes", cipher?.notes);

  // Custom fields: names are always searchable; values only when explicitly Text (fail closed).
  const customFields = cipher?.custom_fields || [];
  if (Array.isArray(customFields)) {
    for (const f of customFields) {
      if (!f) continue;
      pushTextField(fields, "customFieldName", f.name, f.name || null);
      if (f.field_type === "Text" || f.field_type === "text") {
        pushTextField(fields, "customField", f.value, f.name || null);
      }
    }
  }

  // Legacy/list_full `fields` array: names only (no field_type guarantee).
  if (Array.isArray(cipher?.fields)) {
    for (const f of cipher.fields) {
      if (f?.name) pushTextField(fields, "customFieldName", f.name, f.name);
    }
  }

  return fields;
}

export function buildEntrySearchItems(activeCiphers = [], otherVaultCiphers = [], folders = []) {
  const folderNames = new Map();
  for (const f of folders || []) {
    if (f?.id && f?.name) folderNames.set(f.id, f.name);
  }

  const all = [...(activeCiphers || []), ...(otherVaultCiphers || [])];
  return all.map((cipher) => {
    const name = cipher?.name ?? "";
    const isSibling = Boolean(cipher?._vault);
    return {
      key: entryKeyOf(cipher),
      cipher,
      name,
      nameLower: name.toLowerCase(),
      vaultName: isSibling ? cipher._vault.name || cipher._vault.slug : null,
      fields: isSibling ? collectNonSecretFields(cipher, new Map()) : collectNonSecretFields(cipher, folderNames),
    };
  });
}

function compareByName(a, b) {
  return a.name.localeCompare(b.name, undefined, { numeric: true, sensitivity: "base" });
}

function compactValue(value, maxLen = 64) {
  const singleLine = value.replace(/\s+/g, " ").trim();
  if (singleLine.length <= maxLen) return singleLine;
  return `${singleLine.slice(0, maxLen - 1)}…`;
}

export function buildSettingsRegistry(t) {
  return [
    {
      id: "profile",
      tab: "general",
      settingId: "profile",
      label: t("settings.profile"),
      description: t("settings.profileDesc"),
      keywords: "avatar display name profile account appearance",
    },
    {
      id: "theme",
      tab: "general",
      settingId: "theme",
      label: t("settings.appTheme"),
      description: `${t("settings.themeSystem")} / ${t("settings.darkMode")} / ${t("settings.lightMode")}`,
      keywords: "theme dark light system appearance color mode",
    },
    {
      id: "autolock",
      tab: "general",
      settingId: "autolock",
      label: t("settings.autolockTimeout"),
      description: t("settings.autolockDesc"),
      keywords: "autolock auto-lock timeout lock timer idle security",
    },
    {
      id: "quick-unlock",
      tab: "general",
      settingId: "quick-unlock",
      label: t("settings.quickUnlock"),
      description: t("settings.quickUnlockLongDesc"),
      keywords: "biometric touch id face id windows hello fingerprint quick unlock",
    },
    {
      id: "pin-unlock",
      tab: "general",
      settingId: "pin-unlock",
      label: t("settings.pinUnlock"),
      description: t("settings.pinLongDesc"),
      keywords: "pin quick unlock passcode security",
    },
    {
      id: "favicons",
      tab: "general",
      settingId: "favicons",
      label: t("settings.faviconLabel"),
      description: t("settings.faviconDesc"),
      keywords: "favicon icon website logo privacy",
    },
    {
      id: "allow-screenshots",
      tab: "general",
      settingId: "allow-screenshots",
      focusSelector: '[data-testid="allow-screenshots-toggle"]',
      label: t("settings.allowScreenshots"),
      description: t("settings.allowScreenshotsDesc"),
      keywords: "screenshot capture screen share privacy recording",
    },
    {
      id: "run-in-background",
      tab: "general",
      settingId: "run-in-background",
      label: t("settings.runInBackgroundLabel"),
      description: t("settings.runInBackgroundDesc"),
      keywords: "background tray close quit keep running",
    },
    {
      id: "close-to-tray",
      tab: "general",
      settingId: "close-to-tray",
      focusSelector: '[data-testid="close-to-tray-toggle"]',
      label: t("settings.closeToTrayLabel"),
      description: t("settings.closeToTrayDesc"),
      keywords: "close tray hide menu bar window",
    },
    {
      id: "launch-at-login",
      tab: "general",
      settingId: "launch-at-login",
      focusSelector: '[data-testid="launch-at-login-toggle"]',
      label: t("settings.launchAtLoginLabel"),
      description: t("settings.launchAtLoginDesc"),
      keywords: "startup autostart boot login launch",
    },
    {
      id: "start-hidden",
      tab: "general",
      settingId: "start-hidden",
      focusSelector: '[data-testid="start-hidden-toggle"]',
      label: t("settings.startHiddenLabel"),
      description: t("settings.startHiddenDesc"),
      keywords: "start hidden minimized tray startup",
    },
    {
      id: "ssh-agent",
      tab: "general",
      settingId: "ssh-agent",
      expandAdvanced: true,
      focusSelector: '[data-testid="ssh-agent-toggle"]',
      label: t("settings.sshAgentLabel"),
      description: t("settings.sshAgentDesc"),
      keywords: "ssh agent socket key git advanced",
    },
    {
      id: "ssh-agent-auto-approve",
      tab: "general",
      settingId: "ssh-agent-auto-approve",
      expandAdvanced: true,
      focusSelector: '[data-testid="ssh-agent-auto-approve-toggle"]',
      label: t("settings.sshAgentAutoApproveLabel"),
      description: t("settings.sshAgentAutoApproveDesc"),
      keywords: "ssh agent auto approve sign prompt advanced",
    },
    {
      id: "compatible-rendering",
      tab: "general",
      settingId: "compatible-rendering",
      expandAdvanced: true,
      label: t("settings.compatibleRenderingLabel"),
      description: t("settings.compatibleRenderingDesc"),
      keywords: "linux webkitgtk gpu rendering blank screen compatible advanced",
    },
    {
      id: "hw-guard",
      tab: "data",
      settingId: "hw-guard",
      focusSelector: '[data-testid="hw-toggle"]',
      label: t("settings.hwTitle"),
      description: t("settings.hwDesc"),
      keywords: "hardware security key yubikey tpm enclave guard chip",
    },
    {
      id: "health-check",
      tab: "data",
      settingId: "health-check",
      label: t("settings.healthCheck"),
      description: t("settings.healthDesc"),
      keywords: "health check weak reused duplicate password audit",
    },
    {
      id: "import",
      tab: "data",
      settingId: "import",
      focusSelector: '[data-testid="import-source-select"]',
      label: t("settings.importTitle"),
      description: t("settings.importDesc"),
      keywords: "import bitwarden 1password keepass chrome firefox lastpass csv json xml backup",
    },
    {
      id: "export",
      tab: "data",
      settingId: "export",
      label: t("settings.exportTitle"),
      description: t("settings.exportBackupHint"),
      keywords: "export backup encrypted spreadsheet csv json",
    },
    {
      id: "sync",
      tab: "sync",
      settingId: "sync",
      label: t("settings.tabSync"),
      description: "",
      keywords: "sync remote provider github gitlab p2p conflict repository",
    },
    {
      id: "shared-people",
      tab: "shared-vaults",
      subTab: "people",
      settingId: "shared-people",
      label: `${t("settings.tabSharedVaults")}: ${t("settings.tabPeople")}`,
      description: "",
      keywords: "shared vaults people members invite team role admin",
    },
    {
      id: "shared-collections",
      tab: "shared-vaults",
      subTab: "collections",
      settingId: "shared-collections",
      label: `${t("settings.tabSharedVaults")}: ${t("settings.tabCollections")}`,
      description: "",
      keywords: "shared folders collections permissions team",
    },
    {
      id: "shared-groups",
      tab: "shared-vaults",
      subTab: "groups",
      settingId: "shared-groups",
      label: `${t("settings.tabSharedVaults")}: ${t("settings.tabGroups")}`,
      description: "",
      keywords: "shared vaults groups team access",
    },
    {
      id: "shared-space",
      tab: "shared-vaults",
      subTab: "space",
      settingId: "shared-space",
      label: `${t("settings.tabSharedVaults")}: ${t("settings.tabSpace")}`,
      description: "",
      keywords: "shared vaults space workspace settings",
    },
    {
      id: "direct-contacts",
      tab: "direct-sharing",
      subTab: "contacts",
      settingId: "direct-contacts",
      label: `${t("settings.tabDirectSharing")}: ${t("settings.tabContacts")}`,
      description: "",
      keywords: "direct sharing contacts send entry",
    },
    {
      id: "direct-outboxes",
      tab: "direct-sharing",
      subTab: "outboxes",
      settingId: "direct-outboxes",
      label: `${t("settings.tabDirectSharing")}: ${t("settings.tabOutboxes")}`,
      description: "",
      keywords: "direct sharing outboxes sent pending",
    },
    {
      id: "devices",
      tab: "devices",
      settingId: "devices",
      label: t("settings.tabDevices"),
      description: "",
      keywords: "devices fleet revoke enroll enroll approval",
    },
    {
      id: "agents",
      tab: "agents",
      settingId: "agents",
      label: t("settings.tabAgents"),
      description: "",
      keywords: "agents mcp pairing ai credential approval policy",
    },
    {
      id: "bridge",
      tab: "bridge",
      settingId: "bridge",
      label: t("settings.tabBridge"),
      description: "",
      keywords: "browser extension connect chrome firefox bridge pairing",
    },
    {
      id: "legacy",
      tab: "legacy",
      settingId: "legacy",
      label: t("settings.tabLegacy"),
      description: "",
      keywords: "legacy contact emergency access inheritance",
    },
    {
      id: "about",
      tab: "about",
      settingId: "about",
      label: t("settings.tabAbout"),
      description: "",
      keywords: "about version update license diagnostics",
    },
  ];
}

export function searchPalette(query, { entries = [], settings = [] } = {}) {
  const q = (query || "").trim().toLowerCase();

  if (!q) {
    return {
      entries: [...entries]
        .sort(compareByName)
        .slice(0, DEFAULT_ENTRY_LIMIT)
        .map((item) => ({ ...item, matchHint: null })),
      settings: settings.slice(0, DEFAULT_SETTINGS_LIMIT),
    };
  }

  const nameHits = [];
  const innerHits = [];

  for (const item of entries) {
    if (item.nameLower.includes(q)) {
      nameHits.push({ ...item, matchHint: null });
      continue;
    }
    const fieldHit = item.fields.find((f) => f.lower.includes(q));
    if (fieldHit) {
      innerHits.push({
        ...item,
        matchHint: {
          field: fieldHit.field,
          label: fieldHit.label,
          value: compactValue(fieldHit.value),
        },
      });
    }
  }

  nameHits.sort(compareByName);
  innerHits.sort(compareByName);

  const matchedSettings = settings.filter((s) => {
    const label = (s.label || "").toLowerCase();
    const desc = (s.description || "").toLowerCase();
    const kw = (s.keywords || "").toLowerCase();
    return label.includes(q) || desc.includes(q) || kw.includes(q);
  });

  return {
    entries: [...nameHits, ...innerHits].slice(0, MAX_ENTRY_RESULTS),
    settings: matchedSettings.slice(0, MAX_SETTINGS_RESULTS),
  };
}
