/**
 * Pure search, settings registry, and shortcut matchers for CommandPalette.
 *
 * Security invariant: matches non-secret fields only. Passwords, TOTP seeds,
 * card numbers, CVVs, SSNs, passport/license numbers, private keys, bank
 * account numbers, IBANs, and hidden or unknown-type custom field values are
 * never indexed or matched, matching filters.js. Reprompt entries also
 * restrict indexing to name, username, URI, folder, and tags so notes and
 * custom-field values never leak through search hints.
 */

const DEFAULT_ENTRY_LIMIT = 8;
const DEFAULT_SETTINGS_LIMIT = 6;
const MAX_ENTRY_RESULTS = 20;
const MAX_SETTINGS_RESULTS = 12;

const nameCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function normalizeSearchText(value) {
  if (typeof value !== "string") return "";
  return value.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase();
}

export function hasPlatformModifier(e, isMac) {
  if (e.altKey || e.shiftKey) return false;
  return isMac ? Boolean(e.metaKey && !e.ctrlKey) : Boolean(e.ctrlKey && !e.metaKey);
}

/** Prefer ASCII e.key so Dvorak/Colemak match printed keycaps; fall back to
 * physical e.code for non-Latin layouts, matching App.jsx. */
function matchesShortcutKey(e, letter, code) {
  if (typeof e.key === "string" && /^[a-z]$/i.test(e.key)) {
    return e.key.toLowerCase() === letter;
  }
  return e.code === code;
}

export function isOpenPaletteShortcut(e, isMac) {
  return hasPlatformModifier(e, isMac) && matchesShortcutKey(e, "k", "KeyK");
}

export function quickCopyActionForEvent(e, isMac) {
  if (!hasPlatformModifier(e, isMac)) return null;
  if (matchesShortcutKey(e, "u", "KeyU")) return "username";
  if (matchesShortcutKey(e, "p", "KeyP")) return "password";
  if (matchesShortcutKey(e, "t", "KeyT")) return "totp";
  return null;
}

/** The seed wherever the caller's shape carries it: the daemon flattens it
 * to top-level `totp`, the edit form keeps `totp_uri`, and the nested kind
 * JSON holds `kind.data.totp_uri`. */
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
  const password = typeof cipher?.password === "string" && cipher.password.length > 0;
  const totp = Boolean(totpSeedOf(cipher));
  return { username, password, totp };
}

function pushTextField(fields, field, value, label = null) {
  if (typeof value !== "string") return;
  const trimmed = value.trim();
  if (!trimmed) return;
  fields.push({ field, label, value: trimmed, normalized: normalizeSearchText(trimmed) });
}

function collectNonSecretFields(cipher, folderNames) {
  const fields = [];
  const d = cipher?.kind?.data || {};
  const isReprompt = cipher?.reprompt === true;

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

  // Reprompt entries stop here so notes and custom-field values never leak in search hints.
  if (isReprompt) return fields;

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
    const fields = isSibling
      ? collectNonSecretFields(cipher, new Map())
      : collectNonSecretFields(cipher, folderNames);
    const combinedNormalized = [
      normalizeSearchText(name),
      ...fields.map((f) => f.normalized),
    ].join(" ");
    return {
      key: entryKeyOf(cipher),
      cipher,
      name,
      nameNormalized: normalizeSearchText(name),
      combinedNormalized,
      vaultName: isSibling ? cipher._vault.name || cipher._vault.slug : null,
      fields,
    };
  });
}

function compareByName(a, b) {
  return nameCollator.compare(a.name, b.name);
}

/** Window long field values (such as notes) around the first matching token. */
function compactValue(value, tokens = [], maxLen = 64) {
  const singleLine = value.replace(/\s+/g, " ").trim();
  if (singleLine.length <= maxLen) return singleLine;

  const norm = normalizeSearchText(singleLine);
  let matchIdx = -1;
  for (const tok of tokens) {
    const idx = norm.indexOf(tok);
    if (idx !== -1 && (matchIdx === -1 || idx < matchIdx)) {
      matchIdx = idx;
    }
  }

  if (matchIdx <= 12) {
    return `${singleLine.slice(0, maxLen - 1)}…`;
  }

  const start = Math.max(0, Math.min(matchIdx - 16, singleLine.length - maxLen));
  const end = Math.min(singleLine.length, start + maxLen);
  const prefix = start > 0 ? "…" : "";
  const suffix = end < singleLine.length ? "…" : "";
  return `${prefix}${singleLine.slice(start, end).trim()}${suffix}`;
}

export function buildSettingsRegistry(t, opts = {}) {
  const { isMac = false, isLinux = false, runInBackground = true } = opts;

  const all = [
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
      available: () => !isLinux,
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
      available: () => isMac && runInBackground,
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
      available: () => isLinux,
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

  // Filter when caller provides OS flags; keep full list when called with no opts.
  const hasPlatformOpts = "isMac" in opts || "isLinux" in opts;
  if (!hasPlatformOpts) return all;
  return all.filter((item) => (typeof item.available === "function" ? item.available() : true));
}

export function searchPalette(query, { entries = [], settings = [] } = {}) {
  const normQuery = normalizeSearchText(query).trim();
  const tokens = normQuery ? normQuery.split(/\s+/).filter(Boolean) : [];

  if (tokens.length === 0) {
    const sorted = [...entries].sort(compareByName);
    const sliced = sorted.slice(0, DEFAULT_ENTRY_LIMIT).map((item) => ({ ...item, matchHint: null }));
    return {
      entries: sliced,
      settings: settings.slice(0, DEFAULT_SETTINGS_LIMIT),
      totalEntries: sorted.length,
      hasMoreEntries: sorted.length > sliced.length,
    };
  }

  const nameHits = [];
  const innerHits = [];

  for (const item of entries) {
    if (!tokens.every((tok) => item.combinedNormalized.includes(tok))) continue;
    if (tokens.every((tok) => item.nameNormalized.includes(tok))) {
      nameHits.push({ ...item, matchHint: null });
      continue;
    }
    const fieldHit =
      item.fields.find((f) => tokens.some((tok) => f.normalized.includes(tok))) || null;
    innerHits.push({
      ...item,
      matchHint: fieldHit
        ? {
            field: fieldHit.field,
            label: fieldHit.label,
            value: compactValue(fieldHit.value, tokens),
          }
        : null,
    });
  }

  nameHits.sort(compareByName);
  innerHits.sort(compareByName);
  const allMatchedEntries = [...nameHits, ...innerHits];
  const slicedEntries = allMatchedEntries.slice(0, MAX_ENTRY_RESULTS);

  const matchedSettings = settings.filter((s) => {
    const haystack = normalizeSearchText(`${s.label || ""} ${s.description || ""} ${s.keywords || ""}`);
    return tokens.every((tok) => haystack.includes(tok));
  });

  return {
    entries: slicedEntries,
    settings: matchedSettings.slice(0, MAX_SETTINGS_RESULTS),
    totalEntries: allMatchedEntries.length,
    hasMoreEntries: allMatchedEntries.length > slicedEntries.length,
  };
}
