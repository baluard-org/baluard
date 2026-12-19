import { render } from "@solidjs/web";
import { createSignal, Show, For, onSettled, onCleanup, createEffect } from "solid-js";
import { getSettings, updateSettings, normalizeClearSeconds } from "./settings.js";
import { parseRelayList } from "./tether-relay.js";
import { TetherRelay } from "./tether-relay.js";
import { runTetherPing, recordUnreachable, shouldSuggestRepair } from "./tether-session.js";
import { getIdentitySeed } from "./pairing.js";
import { loadWasmCore } from "./wasm-core.js";
import { supportsDeviceFlow } from "./git-provider.js";
import { originOf } from "./url.js";
import { probePasskeyPageState } from "./passkey-probe.js";
import { extractEntryDetails } from "./entry-details.js";
import { t } from "./i18n.js";
// ?inline gives the raw CSS string. It is rendered as a DYNAMIC <style>
// child on purpose: Solid bakes STATIC template children into an HTML
// string and entity-escapes them, which turned every "&" nesting selector
// into "&amp;" and silently killed .toggle.on, :hover, :active and .danger
// rules in real Chrome (text-node insertion never escapes). Keep it dynamic.
import popupCss from "./popup.css?inline";

// Phase 1 popup: first-run welcome -> pairing ceremony -> URL-filtered login
// list + autofill/copy.
//
// States:
//   loading      -> { welcome | not-paired | connecting | ready | no-daemon
//                     | locked | version-skew | error }
//   welcome:     first run (no chrome.storage 'onboarded' flag). One-time.
//   ready:       bridge.match returned matches for the active tab URL.
//   notPaired:   no pairing; show step-by-step Connect guide.
//   connecting:  pair_complete sent, held pending until desktop Approves.
//   locked:      daemon up but active vault locked.
//   noDaemon:    NMH couldn't reach the daemon socket.
//   versionSkew: NMH version < required (background.js hard gate).
//   error:       unexpected / timeout — offer Retry.
//
// Per Decision 2: popup holds NO secrets. The bridge token lives in the NMH.

const [state, setState] = createSignal("loading");
const [matches, setMatches] = createSignal([]);
const [activeVault, setActiveVault] = createSignal("");
const [tabUrl, setTabUrl] = createSignal("");
// G24: eligible-vault rows for the locked/removal chips (popup-owned page,
// so display names are fine here - they never cross to the page principal).
const [vaultChips, setVaultChips] = createSignal([]);
const [error, setError] = createSignal(null);
const [copied, setCopied] = createSignal("");
const [expandedCards, setExpandedCards] = createSignal({});
const [revealedValues, setRevealedValues] = createSignal({});
// Settings view + inline autofill preference (chrome.storage.local).
const [settingsOpen, setSettingsOpen] = createSignal(false);
// Sync tab holds the connection backend and the phone pairing surface;
// General holds autofill/security toggles and the diagnostics panel.
const [settingsTab, setSettingsTab] = createSignal("general");
// Phone pairing (tether, ADR 0114): the committed pins live in
// chrome.storage.local under tetherPairing; relays are plain settings.
const [tetherPairing, setTetherPairing] = createSignal(null);
const [tetherPingState, setTetherPingState] = createSignal(null); // null | "running" | "ok" | "failed" | "expired" | "norelay"
const [tetherUnreachableStamps, setTetherUnreachableStamps] = createSignal([]);

async function testTetherConnection() {
  const record = tetherPairing();
  if (!record?.pins) return;
  // The relays recorded at pairing win; the text field is only the
  // fallback (an edited field must not silently move the session).
  const recorded = parseRelayList((record.relays || []).join(","));
  const relays = recorded.length > 0 ? recorded : parseRelayList(tetherRelaysText());
  if (relays.length === 0) {
    setTetherPingState("norelay");
    return;
  }
  setTetherPingState("running");
  try {
    const wasm = await loadWasmCore({});
    await runTetherPing({
      call: (op, payload) => wasm.call(op, payload),
      now: () => Date.now(),
      pins: record.pins,
      relays,
      openRelay: (url) => new TetherRelay(url),
      identSeedB64: await getIdentitySeed(),
    });
    setTetherPingState("ok");
    setTetherUnreachableStamps([]);
    await Promise.resolve(chrome.storage.local.remove(["tetherUnreachableStamps"])).catch(() => {});
  } catch (e) {
    if (e && e.message === "expired") {
      setTetherPingState("expired");
    } else {
      setTetherPingState("failed");
      const next = recordUnreachable(tetherUnreachableStamps(), Date.now());
      setTetherUnreachableStamps(next);
      await Promise.resolve(
        chrome.storage.local.set({ tetherUnreachableStamps: next }),
      ).catch(() => {});
    }
  }
}
const [tetherRelaysText, setTetherRelaysText] = createSignal("");
const [inlineAutofill, setInlineAutofill] = createSignal(true);
const [copyTotpEnabled, setCopyTotpEnabled] = createSignal(true);
const [autoSubmitEnabled, setAutoSubmitEnabled] = createSignal(false);
const [defaultMgrEnabled, setDefaultMgrEnabled] = createSignal(false);
// Row renders only where the browser ships the control (Chrome-family and
// Firefox do; the guard keeps honest UI on anything else).
const defaultMgrAvailable = Boolean(
  chrome.privacy?.services?.passwordSavingEnabled
);
const [clipboardClear, setClipboardClear] = createSignal(60);
const [passkeysEnabled, setPasskeysEnabled] = createSignal(false);
const [passkeysSupported, setPasskeysSupported] = createSignal(true);
// Diagnostics (settings view): SW-side facts + the active tab's MAIN-world
// probe. Loaded when the settings view opens with passkeys on.
const [pkDiag, setPkDiag] = createSignal(null);
const [pkProbe, setPkProbe] = createSignal(null);

async function refreshPasskeyDiagnostics() {
  if (!passkeysEnabled() || !passkeysSupported()) return;
  // Reset first: a probe that cannot run (no http tab) must not keep the
  // previous tab's verdict on screen.
  setPkProbe(null);
  setPkDiag(null);
  try {
    // send() resolves with the payload itself.
    const payload = await send("passkey.diagnostics");
    if (payload) setPkDiag(payload);
  } catch {}
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id && /^https?:/i.test(tab.url || "")) {
      const frames = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        world: "MAIN",
        func: probePasskeyPageState,
      });
      if (frames && frames[0] && frames[0].result) setPkProbe(frames[0].result);
    }
  } catch {}
}
// Live TOTP ring clock. Windows are epoch-aligned, so the drained fraction
// is just now mod the row's period — no code is ever fetched for display.
const [nowSec, setNowSec] = createSignal(Date.now() / 1000);
// G24 section 4.11: vault attribution renders only when two or more
// eligible vaults contribute, so a single-vault user never sees merge UI.
// Popup-wide search over every unlocked vault's metadata. Results are
// server-capped at 20; the popup debounces keystrokes and drops stale
// responses by sequence number.
const [searchQuery, setSearchQuery] = createSignal("");
const [searchResults, setSearchResults] = createSignal(null);
const searchActive = () => searchQuery().trim().length > 0;
let searchSeq = 0;
let searchTimer = null;
let uiRestored = false;
let userInteractedDuringBoot = false;

function markUserUiInteraction() {
  uiRestored = true;
  userInteractedDuringBoot = true;
}

function resetSearchAndCards() {
  clearTimeout(searchTimer);
  searchSeq++;
  setSearchQuery("");
  setSearchResults(null);
  setExpandedCards({});
  setRevealedValues({});
  savePopupUiState({ searchQuery: "", expandedKeys: [], scrollY: 0 });
}

async function executeSearch(trimmed, seq) {
  try {
    const payload = await Promise.race([
      send("bridge.search", { query: trimmed }),
      timeout(8000, "timeout"),
    ]);
    if (seq !== searchSeq) return [];
    const data = JSON.parse(payload || "{}");
    const rows = Array.isArray(data.matches) ? data.matches : [];
    const mapped = rows.map((m) => ({ ...m, from_search: true }));
    setSearchResults(mapped);
    return mapped;
  } catch (err) {
    if (seq !== searchSeq) return [];
    // A lock state change moves the whole popup, like refresh() does.
    if (err.code === "locked" || err.code === "no-daemon" || err.code === "version-skew") {
      setStatePersisted(err.code === "locked" ? "locked" : err.code);
      return [];
    }
    setSearchResults([]);
    return [];
  }
}

function onSearchInput(e) {
  markUserUiInteraction();
  const q = e.target.value;
  setSearchQuery(q);
  savePopupUiState({ searchQuery: q });
  clearTimeout(searchTimer);
  const seq = ++searchSeq;
  const trimmed = q.trim();
  if (!trimmed) {
    setSearchResults(null);
    return;
  }
  searchTimer = setTimeout(() => {
    void executeSearch(trimmed, seq);
  }, 300);
}

function multiVault() {
  const rows = searchActive() ? searchResults() || [] : matches();
  return new Set(rows.map((m) => m.vault_slug).filter(Boolean)).size > 1;
}

// Locked-space chips ask the desktop to unlock (bridge.request_unlock,
// section 4.7 v2). No unlock route ever accepts a password here: the
// desktop shows the ask and its approval IS the unlock.
const [unlockRequested, setUnlockRequested] = createSignal(new Set());

async function askUnlock(c) {
  if (unlockRequested().has(c.slug)) return;
  try {
    await send("bridge.request_unlock", { slug: c.slug });
    const next = new Set(unlockRequested());
    next.add(c.slug);
    setUnlockRequested(next);
  } catch (e) {
    // Lifecycle errors must move the popup, not vanish into a signal the
    // ready view never renders.
    if (e.code === "locked" || e.code === "no-daemon" || e.code === "version-skew") {
      setStatePersisted(e.code);
    } else {
      setError(e.message);
    }
  }
}

// Pairing code typed by the user (audit C13): proves the pair_complete
// comes from the person watching the desktop ceremony panel.
const [pairCode, setPairCode] = createSignal("");

// Standalone Git mode (ADR 0118) signals. Secrets stay transient in signals
// and are cleared immediately after unlock.
const [backendMode, setBackendMode] = createSignal("native");
const [saProvider, setSaProvider] = createSignal("github");
const [saRepo, setSaRepo] = createSignal("");
const [saBranch, setSaBranch] = createSignal("main");
const [saBaseUrl, setSaBaseUrl] = createSignal("");
const [saAdvanced, setSaAdvanced] = createSignal(false);
const [saToken, setSaToken] = createSignal("");
const [saRefreshToken, setSaRefreshToken] = createSignal("");
const [saPhrase, setSaPhrase] = createSignal("");
const [saPassword, setSaPassword] = createSignal("");
const [saKeepSession, setSaKeepSession] = createSignal(false);
const [saRememberVault, setSaRememberVault] = createSignal(false);
const [saAuthType, setSaAuthType] = createSignal("");
const [saRemembered, setSaRemembered] = createSignal(null);
const [saRememberedList, setSaRememberedList] = createSignal([]);
const [saSelectedVaultId, setSaSelectedVaultId] = createSignal("");
const [saAddingNew, setSaAddingNew] = createSignal(false);
const [saStep, setSaStep] = createSignal(1);
const [saDeviceSession, setSaDeviceSession] = createSignal(null);
const [saShowTokenInput, setSaShowTokenInput] = createSignal(false);
const [saRepos, setSaRepos] = createSignal([]);
const [saReposLoading, setSaReposLoading] = createSignal(false);
const [saManualRepo, setSaManualRepo] = createSignal(false);
const [saUsePhrase, setSaUsePhrase] = createSignal(false);
const [saAccessCode, setSaAccessCode] = createSignal("");
let saAccessPollTimer = null;
const [saBusy, setSaBusy] = createSignal(false);
const [saError, setSaError] = createSignal("");
const [saSkipped, setSaSkipped] = createSignal(0);
const [saActiveRepo, setSaActiveRepo] = createSignal("");

const SA_WIZARD_STATE_KEY = "standaloneWizardState";

function getSaWizardState() {
  return new Promise((resolve) => {
    try {
      if (!chrome?.storage?.session) return resolve(null);
      chrome.storage.session.get([SA_WIZARD_STATE_KEY], (res) => {
        resolve(res?.[SA_WIZARD_STATE_KEY] || null);
      });
    } catch {
      resolve(null);
    }
  });
}

function saveSaWizardState(wiz) {
  try {
    if (!chrome?.storage?.session) return;
    if (!wiz) chrome.storage.session.remove([SA_WIZARD_STATE_KEY]);
    else chrome.storage.session.set({ [SA_WIZARD_STATE_KEY]: wiz });
  } catch {}
}

// Session-scoped UI state so closing/reopening the popup (e.g. clicking into
// a page field to paste a copied username) preserves search, expanded cards,
// settings view, and scroll position without storing any secrets.
const POPUP_UI_STATE_KEY = "popupUiState";
let lastSavedUiState = {
  searchQuery: "",
  expandedKeys: [],
  scrollY: 0,
  settingsOpen: false,
};

function getPopupUiState() {
  return new Promise((resolve) => {
    try {
      if (!chrome?.storage?.session) return resolve(null);
      let settled = false;
      let timerId = null;
      const done = (res) => {
        if (settled) return;
        settled = true;
        clearTimeout(timerId);
        resolve(res?.[POPUP_UI_STATE_KEY] || null);
      };
      timerId = setTimeout(() => done(null), 500);
      const maybePromise = chrome.storage.session.get([POPUP_UI_STATE_KEY], done);
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(done, () => done(null));
      }
    } catch {
      resolve(null);
    }
  });
}

function savePopupUiState(patch = {}) {
  try {
    const next = {
      ...lastSavedUiState,
      ...patch,
    };
    lastSavedUiState = next;
    if (!chrome?.storage?.session) return;
    if (
      !next.searchQuery.trim() &&
      next.expandedKeys.length === 0 &&
      !next.scrollY &&
      !next.settingsOpen
    ) {
      Promise.resolve(chrome.storage.session.remove([POPUP_UI_STATE_KEY])).catch(() => {});
    } else {
      Promise.resolve(chrome.storage.session.set({ [POPUP_UI_STATE_KEY]: next })).catch(() => {});
    }
  } catch {}
}

function updateSettingsOpen(open) {
  markUserUiInteraction();
  setSettingsOpen(open);
  savePopupUiState({ settingsOpen: open });
  if (!open) setSettingsTab("general");
}

// First-run flag: persisted in chrome.storage.local. Onboarded users skip the
// welcome screen on subsequent opens.
const ONBOARDED_KEY = "onboarded";
// Last-known resting state, so reopening the popup shows something useful
// instantly instead of flashing "Loading…" while we re-probe the SW/NMH.
// Resting states are cached; "connecting" is cached too but only resumed
// within the pairing TTL (see boot()). "loading" / "welcome" are never.
const LAST_STATE_KEY = "last_state";
const CACHEABLE_STATES = new Set(["not-paired", "no-daemon", "locked", "ready", "connecting"]);

// Where to send users who don't have the app yet. Single source of truth.
const DOWNLOAD_URL = "https://baluard.app";

function BaluardSpinner(props) {
  return (
    <svg
      width={props.size || 18}
      height={props.size || 18}
      fill="currentColor"
      viewBox="0 0 24 24"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      <rect class="baluard-spinner-rect" x="1" y="1" rx="1" width="10" height="10" />
      <rect class="baluard-spinner-rect baluard-spinner-rect-2" x="1" y="1" rx="1" width="10" height="10" />
      <rect class="baluard-spinner-rect baluard-spinner-rect-3" x="1" y="1" rx="1" width="10" height="10" />
    </svg>
  );
}

/// Reject after `ms`. Used to race against SW round-trips that may never
/// resolve (MV3 service worker can be GC'd mid-request, orphaning the popup's
/// sendMessage callback — leaving it stuck on "Loading…" forever).
function timeout(ms, label) {
  let timerId;
  const p = new Promise((_resolve, reject) => {
    timerId = setTimeout(() => reject(new TimeoutError(label)), ms);
  });
  // Losing racers must not leave their timers in the event loop.
  p.finally(() => clearTimeout(timerId)).catch(() => {});
  return p;
}

class TimeoutError extends Error {
  constructor(label) {
    super(label);
    this.code = "timeout";
  }
}

// Wrap chrome.runtime.sendMessage in a Promise.
function send(action, payload = {}) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ action, payload }, (resp) => {
      if (chrome.runtime.lastError) {
        reject(new Error(chrome.runtime.lastError.message));
        return;
      }
      if (resp && resp.ok) resolve(resp.payload);
      else reject(buildErr(resp));
    });
  });
}

function buildErr(resp) {
  const e = new Error((resp && resp.error) || "unknown");
  e.code = (resp && resp.code) || "proto";
  return e;
}

// Persist resting states so the next popup open shows something useful
// instantly instead of "Loading…". Transient states are never cached.
// Pairing TTL must match the daemon's PENDING_TTL_SECONDS so a cached
// `connecting` state is only resumed while the held ceremony is still live.
function persistState(s) {
  if (CACHEABLE_STATES.has(s)) {
    try {
      chrome.storage.local.set({ [LAST_STATE_KEY]: { state: s, at: Date.now() } });
    } catch {}
  }
}

// set + persist wrapper.
function setStatePersisted(s) {
  if (s !== "ready") {
    resetSearchAndCards();
  }
  setState(s);
  persistState(s);
}

async function refresh(silent = false) {
  // Only show the loading spinner when we have nothing cached to show. When
  // `silent`, we keep the current (cached) resting state on screen while the
  // re-probe runs, so reopening the popup never flashes "Loading…".
  if (!silent) {
    markUserUiInteraction();
    resetSearchAndCards();
    setState("loading");
  }
  setError(null);
  try {
    if (backendMode() === "standalone") {
      try {
        const stPayload = await send("standalone.status", {});
        const st = JSON.parse(stPayload || "{}");
        const list = Array.isArray(st.rememberedVaults)
          ? st.rememberedVaults
          : st.remembered
          ? [st.remembered]
          : [];
        setSaRememberedList(list);
        const curSel = saSelectedVaultId();
        const nextId = list.some((v) => v.id === curSel)
          ? curSel
          : st.activeRememberedId || list[0]?.id || "";
        setSaSelectedVaultId(nextId);
        setSaRemembered(list.find((v) => v.id === nextId) || st.remembered || null);
        if (typeof st.skipped === "number") setSaSkipped(st.skipped);
        setSaActiveRepo(st.unlocked && st.repo ? st.repo : "");
        if (!st.unlocked) {
          const wiz = await getSaWizardState();
          if (list.length === 0 || (wiz && wiz.step === 4 && wiz.repo)) {
            const devPayload = await send("standalone.device_status", {});
            const dev = JSON.parse(devPayload || "{}").session;
            if (dev && dev.status === "authorized" && dev.token) {
              setSaProvider(dev.provider || saProvider());
              setSaBaseUrl(dev.baseUrl || "");
              setSaToken(dev.token);
              setSaRefreshToken(dev.refreshToken || "");
              setSaAuthType("oauth");
              setSaDeviceSession(null);
              if (wiz && wiz.step === 4 && wiz.repo) {
                setSaRepo(wiz.repo);
                setSaBranch(wiz.branch || "main");
                if (list.length > 0) setSaAddingNew(true);
                setSaStep(4);
              } else {
                setSaStep(3);
                void loadSaRepos(dev.token, "oauth");
              }
            } else if (dev && dev.status === "pending" && list.length === 0) {
              setSaProvider(dev.provider || saProvider());
              setSaBaseUrl(dev.baseUrl || "");
              setSaDeviceSession(dev);
              setSaStep(2);
              watchSaDeviceStatus();
            }
          }
        }
      } catch {}
    }
    // Onboarded gate: first-time users see the welcome screen first.
    const onboarded = await getOnboarded();
    if (!onboarded) {
      resetSearchAndCards();
      setState("welcome");
      return;
    }
    // Get the active tab URL for matching.
    const url = await getActiveTabUrl();
    setTabUrl(url);
    if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
      if (backendMode() === "standalone") {
        await Promise.race([send("bridge.match", { url: "" }), timeout(8000, "timeout")]);
      }
      // Non-web tab: show ready-but-empty (no autofill context).
      setMatches([]);
      setActiveVault("");
      setVaultChips([]);
      setStatePersisted("ready");
      return;
    }
    // Race the SW round-trip against a timeout so the popup can never wedge.
    const payload = await Promise.race([
      send("bridge.match", { url }),
      timeout(8000, "timeout"),
    ]);
    const data = JSON.parse(payload || "{}");
    setMatches(data.matches || []);
    setActiveVault(data.active_vault || "");
    setVaultChips(data.vaults || []);
    setStatePersisted("ready");
  } catch (e) {
    setError(e.message);
    // Map the error code to a popup state.
    if (e.code === "not-paired") setStatePersisted("not-paired");
    else if (e.code === "locked") setStatePersisted("locked");
    else if (e.code === "no-daemon") setStatePersisted("no-daemon");
    else {
      resetSearchAndCards();
      if (e.code === "version-skew") setState("version-skew");
      else setState("error");
    }
  }
}

function getOnboarded() {
  return new Promise((resolve) => {
    chrome.storage.local.get([ONBOARDED_KEY], (res) => {
      resolve(Boolean(res && res[ONBOARDED_KEY]));
    });
  });
}

function markOnboarded() {
  return new Promise((resolve) => {
    chrome.storage.local.set({ [ONBOARDED_KEY]: true }, () => resolve());
  });
}

function getActiveTabUrl() {
  return new Promise((resolve) => {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      resolve(tabs[0]?.url || "");
    });
  });
}

async function dismissWelcome() {
  // First run is guaranteed unpaired — skip the bridge.match round-trip
  // (and its loading flash) and go straight to the pair-guide wizard.
  await markOnboarded();
  setStatePersisted("not-paired");
}

async function showWelcomeGuide() {
  stopSaDevicePoll();
  stopSaAccessPoll();
  setSaDeviceSession(null);
  setError(null);
  setSaError("");
  setSettingsOpen(false);
  await new Promise((resolve) => {
    chrome.storage.local.set({ [ONBOARDED_KEY]: false }, () => resolve());
  });
  setState("welcome");
}

async function connect() {
  const code = pairCode().trim();
  const browser = detectBrowser();
  if (!code) return;
  setStatePersisted("connecting");
  setError(null);
  try {
    // pair_complete carries the pairing code (audit C13). The daemon
    // verifies it before registering this caller as the ceremony waiter,
    // so a same-user process cannot silently win the pairing race. The
    // request is then held pending until the desktop user clicks Approve.
    // Race against the daemon TTL so a never-approved ceremony can't wedge
    // the popup — the user gets a clear expiry instead of a spinner.
    await Promise.race([
      send("bridge.pair_complete", { name: browser, browser, code }),
      timeout(PAIR_TTL_MS, "pair-timeout"),
    ]);
    // Paired! Mark onboarded + refresh into the ready state.
    await markOnboarded();
    refresh(true);
  } catch (e) {
    const strings = STRINGS[detectLocale()] || STRINGS.en;
    if (e.code === "pair-timeout") setError(strings.pairExpired);
    else if (/pair code/i.test(e.message || "")) setError(strings.wrongCode);
    else setError(e.message);
    setStatePersisted("not-paired");
  }
}

function detectBrowser() {
  const ua = (navigator.userAgent || "").toLowerCase();
  if (ua.includes("firefox")) return "firefox";
  if (ua.includes("edg/")) return "edge";
  if (ua.includes("chromium")) return "chromium";
  return "chrome";
}

async function fill(entry) {
  try {
    // Slug-scoped reads always carry the tab URL: the daemon enforces the
    // URI match server-side even for a foreign (merge-eligible) vault.
    // Search rows are user-picked, so they omit the URL and ride the
    // daemon's no-URL (popup-picked) path like URI-less entries.
    const payload = await send("vault.get", {
      id: entry.id,
      url: entry.from_search ? "" : tabUrl(),
      vault_slug: entry.vault_slug || "",
    });
    const cred = JSON.parse(payload || "{}");
    const tabOrigin = originOf(tabUrl());
    if (entry.from_search) {
      const uris = Array.isArray(cred.kind?.data?.uris)
        ? cred.kind.data.uris.map((u) => (typeof u === "string" ? u : u?.uri)).filter(Boolean)
        : Array.isArray(cred.uris)
          ? cred.uris.filter(Boolean)
          : [];
      const matchesTab = uris.some((u) => originOf(u) === tabOrigin);
      if (uris.length > 0 && !matchesTab && typeof window.confirm === "function") {
        if (!window.confirm(`"${entry.name || "Entry"}" does not match ${tabOrigin || "this page"}. Fill anyway?`)) {
          return;
        }
      }
    }
    const safeCustomFields = Array.isArray(cred.custom_fields)
      ? cred.custom_fields.filter(
          (f) => f && String(f.field_type || f.type || "").toLowerCase() !== "hidden" && !f.concealed
        )
      : [];
    // Fetch the fresh code when the entry has TOTP configured (cred.totp is
    // only a presence flag here — the seed itself is never read or stored).
    // content.js fills it only when a TOTP field exists on the page.
    let totpCode = "";
    if (cred.totp) {
      try {
        const t = await send("cipher.totp_code", {
          id: entry.id,
          url: entry.from_search ? "" : tabUrl(),
          vault_slug: entry.vault_slug || "",
        });
        const raw = typeof t === "string" ? t : (t && t.payload) || "{}";
        totpCode = JSON.parse(raw).code || "";
      } catch {
        totpCode = "";
      }
      if (totpCode && copyTotpEnabled()) {
        // Same surfacing as copyField: a silent copy failure would leave the
        // user pasting nothing at the 2FA step.
        clipboardCopy(totpCode).catch((e) => setError(e.message));
      }
    }
    // Popup-initiated fills watch same-page dynamic steps via content.js,
    // without creating a cross-navigation SW resume session (inline fill only).
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tabId = tabs[0]?.id;
      if (tabId == null) return;
      chrome.scripting.executeScript({
        target: { tabId, frameIds: [0] }, // top-frame only (Decision 9)
        files: ["content.js"],
      }, () => {
        if (chrome.runtime.lastError) return;
        const isCardEntry = cred.kind?.type === "card" || entry.cipher_type === "card";
        const message = isCardEntry
          ? {
              type: "baluard-fill",
              kind: "card",
              expectedOrigin: tabOrigin,
              card: {
                ...(cred.kind?.data || {}),
                custom_fields: safeCustomFields,
              },
            }
          : {
              type: "baluard-fill",
              // B1: origin (scheme+host+port), not hostname — blocks the
              // https -> http downgrade fill. content.js compares location.origin.
              expectedOrigin: tabOrigin,
              credential: {
                username: cred.username || "",
                password: cred.password || "",
                totpCode,
                custom_fields: safeCustomFields,
              },
              autoSubmit: !entry.from_search && autoSubmitEnabled(),
            };
        chrome.tabs.sendMessage(tabId, message, { frameId: 0 });
        window.close();
      });
    });
  } catch (e) {
    // Lifecycle errors must move the popup, not vanish into a signal the
    // ready view never renders.
    if (e.code === "locked" || e.code === "no-daemon" || e.code === "version-skew") {
      setStatePersisted(e.code);
    } else {
      setError(e.message);
    }
  }
}

// Byte-capped slice by code points: never strands a surrogate half (which
// would make encodeURIComponent throw) and mirrors the Rust parser's
// byte-unit caps.
const textEncoder = new TextEncoder();
function byteCap(value, max) {
  // toWellFormed() replaces lone surrogates with U+FFFD so encodeURIComponent
  // downstream can never throw on a hostile page title.
  let out = "";
  let len = 0;
  for (const ch of value.toWellFormed()) {
    const size = textEncoder.encode(ch).length;
    if (len + size > max) break;
    out += ch;
    len += size;
  }
  return out;
}

function addEntryInApp() {
  // Opens baluard://new/<slug>?uri=..&name=..; the desktop app prefills the
  // add-entry form with the site URL and tab title so saving needs no typing.
  // URL and title come from the same query result so they always describe
  // the same tab.
  const slug = activeVault();
  if (!slug) return;
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    if (chrome.runtime.lastError) return;
    const tab = tabs?.[0];
    const url = tab?.url || "";
    if (!url.startsWith("http://") && !url.startsWith("https://")) return;
    const uri = byteCap(url, 2048);
    const name = byteCap(tab?.title || "", 200);
    chrome.tabs.create({
      url: `baluard://new/${slug}?uri=${encodeURIComponent(uri)}&name=${encodeURIComponent(name)}`,
    });
  });
}

function viewInApp(entry) {
  // Opens baluard://entry/<slug>/<id>; the OS hands it to the desktop app,
  // which navigates to the entry (asking for unlock first when locked).
  if (!entry?.id || !entry?.vault_slug) return;
  chrome.tabs.create({ url: `baluard://entry/${entry.vault_slug}/${entry.id}` });
}

async function copyField(entry, field) {
  try {
    const payload = await send("vault.get", {
      id: entry.id,
      url: entry.from_search ? "" : tabUrl(),
      vault_slug: entry.vault_slug || "",
    });
    const cred = JSON.parse(payload || "{}");
    const val = cred[field] || "";
    await clipboardCopy(val);
    setCopied(`${field}-${entry.id}`);
    setTimeout(() => setCopied(""), 2000);
  } catch (e) {
    // Lifecycle errors must move the popup, not vanish into a signal the
    // ready view never renders.
    if (e.code === "locked" || e.code === "no-daemon" || e.code === "version-skew") {
      setStatePersisted(e.code);
    } else {
      setError(e.message);
    }
  }
}

// Degrees of border already drained (clockwise from 12 o'clock), empty
// when the row carries no usable period.
function totpSweepDeg(m) {
  if (!m.totp_period) return "";
  const periodMs = m.totp_period * 1000;
  const elapsed = ((nowSec() * 1000) % periodMs + periodMs) % periodMs;
  return `${((elapsed / periodMs) * 360).toFixed(2)}deg`;
}

async function copyTotp(entry) {
  try {
    const code = await send("cipher.totp_code", {
      id: entry.id,
      url: entry.from_search ? "" : tabUrl(),
      vault_slug: entry.vault_slug || "",
    });
    const parsed = JSON.parse(code || "{}");
    await clipboardCopy(parsed.code || "");
    setCopied(`totp-${entry.id}`);
    setTimeout(() => setCopied(""), 2000);
  } catch (e) {
    // Lifecycle errors must move the popup, not vanish into a signal the
    // ready view never renders.
    if (e.code === "locked" || e.code === "no-daemon" || e.code === "version-skew") {
      setStatePersisted(e.code);
    } else {
      setError(e.message);
    }
  }
}

function cardKey(entry) {
  return `${entry?.vault_slug || ""}:${entry?.id || ""}`;
}

async function expandEntry(entry) {
  const key = cardKey(entry);
  setExpandedCards((prev) => ({ ...prev, [key]: { status: "loading" } }));
  try {
    const payload = await send("vault.get", {
      id: entry.id,
      url: entry.from_search ? "" : tabUrl(),
      vault_slug: entry.vault_slug || "",
    });
    const cred = JSON.parse(payload || "{}");
    const details = extractEntryDetails(cred, t);
    setExpandedCards((prev) => {
      if (!prev[key]) return prev;
      return { ...prev, [key]: { status: "ready", details } };
    });
  } catch (e) {
    if (e.code === "locked" || e.code === "no-daemon" || e.code === "version-skew") {
      setStatePersisted(e.code);
      return;
    }
    setExpandedCards((prev) => {
      if (!prev[key]) return prev;
      return { ...prev, [key]: { status: "error" } };
    });
  }
}

async function restoreExpandedCards(rows, keys) {
  if (!Array.isArray(keys) || keys.length === 0 || !Array.isArray(rows)) return;
  const wanted = new Set(keys);
  const toRestore = rows.filter((m) => wanted.has(cardKey(m)));
  await Promise.all(toRestore.map((m) => expandEntry(m)));
}

async function toggleExpand(entry) {
  markUserUiInteraction();
  const key = cardKey(entry);
  const current = expandedCards();
  if (current[key]) {
    const next = { ...current };
    delete next[key];
    setExpandedCards(next);
    setRevealedValues((prev) => {
      const prefix = `${key}:`;
      const nextRev = {};
      for (const k of Object.keys(prev)) {
        if (!k.startsWith(prefix)) nextRev[k] = prev[k];
      }
      return nextRev;
    });
    savePopupUiState({ expandedKeys: Object.keys(next) });
    return;
  }
  const next = { ...current, [key]: { status: "loading" } };
  savePopupUiState({ expandedKeys: Object.keys(next) });
  await expandEntry(entry);
}

function toggleReveal(entry, fieldKey) {
  const rk = `${cardKey(entry)}:${fieldKey}`;
  setRevealedValues((prev) => ({ ...prev, [rk]: !prev[rk] }));
}

async function copyDetailValue(entry, fieldKey, val) {
  try {
    await clipboardCopy(val || "");
    setCopied(`detail-${entry.id}-${fieldKey}`);
    setTimeout(() => setCopied(""), 2000);
  } catch (e) {
    setError(e.message);
  }
}



// Clipboard via an offscreen document (service worker has no DOM). The
// background.js handles the offscreen lifecycle; here we just post a message.
// B8: Firefox has no offscreen API — the SW signals {fallback: true} and
// the copy happens HERE, where the user gesture and document focus satisfy
// navigator.clipboard. Best-effort 20s auto-clear while the popup is open
// (mirrors the offscreen clear on Chrome; the timer dies with the popup).
function clipboardCopy(text) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage({ action: "clipboard-copy", text }, (resp) => {
      if (chrome.runtime.lastError) reject(new Error(chrome.runtime.lastError.message));
      else if (resp && resp.ok && resp.fallback) {
        navigator.clipboard
          .writeText(text)
          .then(async () => {
            const seconds = normalizeClearSeconds((await getSettings()).clipboardClearSeconds);
            // Overwrite with a space (matches the offscreen clear):
            // clipboard managers record a space, not a captured secret.
            if (seconds > 0) {
              setTimeout(
                () => navigator.clipboard.writeText(" ").catch(() => {}),
                seconds * 1000
              );
            }
            resolve();
          })
          .catch(() => reject(new Error("clipboard failed")));
      } else if (resp && resp.ok) resolve();
      else reject(new Error("clipboard failed"));
    });
  });
}

// On open: restore the last resting state instantly (no loading flash),
// then re-probe silently so the state refreshes in the background.
function getLastState() {
  return new Promise((resolve) => {
    chrome.storage.local.get([LAST_STATE_KEY], (res) => {
      const v = res && res[LAST_STATE_KEY];
      // Legacy scalar form or missing -> treat as no cached state.
      if (!v || typeof v === "string") return resolve({ state: "", age_ms: Infinity });
      resolve({ state: v.state || "", age_ms: Date.now() - (v.at || 0) });
    });
  });
}

// Pairing ceremony TTL. Must match the daemon's PENDING_TTL_SECONDS so a
// cached `connecting` state is only resumed while the held ceremony is live.
const PAIR_TTL_MS = 120_000;

async function loadSettings() {
  const s = await getSettings();
  setInlineAutofill(Boolean(s.inlineAutofill));
  setCopyTotpEnabled(Boolean(s.copyTotp));
  setAutoSubmitEnabled(Boolean(s.autoSubmit));
  setClipboardClear(normalizeClearSeconds(s.clipboardClearSeconds));
  setPasskeysEnabled(Boolean(s.enablePasskeys));
  setDefaultMgrEnabled(Boolean(s.defaultPasswordManager));
  setBackendMode(s.backendMode === "standalone" ? "standalone" : "native");
  setTetherRelaysText((s.tetherRelays || []).join(", "));
  if (s.standaloneConfig) {
    setSaProvider(s.standaloneConfig.provider || "github");
    setSaRepo(s.standaloneConfig.repo || "");
    setSaBranch(s.standaloneConfig.branch || "main");
    setSaBaseUrl(s.standaloneConfig.baseUrl || "");
    setSaAdvanced(Boolean(s.standaloneConfig.baseUrl));
    setSaKeepSession(Boolean(s.standaloneConfig.keepInSession));
  }
  const flags = await Promise.resolve(
    chrome.storage.local.get(["passkeysWorldUnsupported"])
  ).catch(() => ({}));
  setPasskeysSupported(
    !flags.passkeysWorldUnsupported &&
      typeof chrome.scripting?.registerContentScripts === "function"
  );
  const tether = await Promise.resolve(
    chrome.storage.local.get(["tetherPairing", "tetherUnreachableStamps"])
  ).catch(() => ({}));
  setTetherPairing(tether.tetherPairing || null);
  setTetherUnreachableStamps(
    Array.isArray(tether.tetherUnreachableStamps) ? tether.tetherUnreachableStamps : []
  );
}

async function boot() {
  uiRestored = false;
  userInteractedDuringBoot = false;
  await loadSettings();
  const [cached, savedUi] = await Promise.all([getLastState(), getPopupUiState()]);
  lastSavedUiState = savedUi
    ? {
        searchQuery: typeof savedUi.searchQuery === "string" ? savedUi.searchQuery : "",
        expandedKeys: Array.isArray(savedUi.expandedKeys) ? savedUi.expandedKeys : [],
        scrollY: typeof savedUi.scrollY === "number" ? savedUi.scrollY : 0,
        settingsOpen: Boolean(savedUi.settingsOpen),
      }
    : { searchQuery: "", expandedKeys: [], scrollY: 0, settingsOpen: false };
  if (cached.state) setState(cached.state);
  if (savedUi?.settingsOpen) setSettingsOpen(true);
  const savedQuery = typeof savedUi?.searchQuery === "string" ? savedUi.searchQuery : "";
  const savedTrimmed = savedQuery.trim();
  if (savedTrimmed && cached.state === "ready") setSearchQuery(savedQuery);
  // Resume an in-flight pairing ceremony ONLY if still within the daemon's
  // TTL window. If the prior attempt expired (user closed the popup and the
  // desktop never approved), fall through to a fresh probe rather than
  // blindly re-issuing a pair_complete that would just time out again.
  if (cached.state === "connecting" && cached.age_ms < PAIR_TTL_MS) {
    // Guard: pairing may have already completed while the popup was closed
    // (the prior pair_complete succeeded but its response died with the
    // closed popup). Probe bridge.match first; if we're no longer
    // not-paired, the ceremony is done — skip reissuing and go straight to
    // refresh (lands on ready/locked). Only reissue if still not-paired.
    const still = await isStillUnpaired();
    if (still) {
      uiRestored = true;
      connect();
      return;
    }
  }
  // Stale `connecting`: surface the expiry so the user isn't left waiting.
  if (cached.state === "connecting") {
    const strs = STRINGS[detectLocale()] || STRINGS.en;
    setError(strs.pairExpired);
    setStatePersisted("not-paired");
  }
  if (backendMode() === "standalone") {
    try {
      const raw = await send("standalone.access_status", {});
      const st = JSON.parse(raw || "{}");
      if (st.status === "pending" && st.code) {
        setSaAccessCode(String(st.code));
        setSaStep(4);
        setSaAddingNew(true);
        setStatePersisted("standalone-setup");
        startSaAccessUiPoll();
        uiRestored = true;
        return;
      }
    } catch {}
  }
  const bootSeq = savedTrimmed ? ++searchSeq : searchSeq;
  const searchPromise = savedTrimmed ? executeSearch(savedTrimmed, bootSeq) : null;
  await refresh(true);
  if (state() === "ready" && !userInteractedDuringBoot && searchSeq === bootSeq) {
    if (savedTrimmed) setSearchQuery(savedQuery);
    // Await search before vault.get so the daemon refreshes search_hits for non-active vaults.
    const activeRows = searchPromise ? await searchPromise : matches();
    if (
      state() === "ready" &&
      !userInteractedDuringBoot &&
      searchSeq === bootSeq &&
      Array.isArray(savedUi?.expandedKeys) &&
      savedUi.expandedKeys.length > 0
    ) {
      await restoreExpandedCards(activeRows, savedUi.expandedKeys);
    }
    if (
      state() === "ready" &&
      !userInteractedDuringBoot &&
      typeof savedUi?.scrollY === "number" &&
      savedUi.scrollY > 0
    ) {
      requestAnimationFrame(() => window.scrollTo?.(0, savedUi.scrollY));
    }
  }
  uiRestored = true;
}

/// Quick probe: is there still NO pairing? Returns true if the NMH reports
/// not-paired (ceremony not yet completed). Any other outcome (locked, ready,
/// no-daemon, error) means a pairing exists or the daemon is unreachable — in
/// which case we must NOT reissue pair_complete.
async function isStillUnpaired() {
  try {
    await send("bridge.match", { url: "https://example.com" });
    return false; // paired (reached the daemon + matched without error)
  } catch (e) {
    return e.code === "not-paired";
  }
}

onSettled(() => {
  const iv = setInterval(() => setNowSec(Date.now() / 1000), 500);
  onCleanup(() => clearInterval(iv));
});
onSettled(() => void boot());

let saPollTimer = null;

function stopSaDevicePoll() {
  if (saPollTimer) {
    clearTimeout(saPollTimer);
    saPollTimer = null;
  }
}

async function loadSaRepos(tokenOverride = "", authTypeOverride = "") {
  const tok = (tokenOverride || saToken()).trim();
  if (!tok) return;
  setSaReposLoading(true);
  setSaError("");
  try {
    const payload = await send("standalone.list_repos", {
      provider: saProvider(),
      token: tok,
      authType: authTypeOverride || saAuthType(),
      baseUrl: saBaseUrl().trim(),
    });
    const parsed = JSON.parse(payload || "{}");
    const list = parsed.repos || [];
    setSaRepos(list);
    if (list.length === 0) {
      setSaManualRepo(true);
    }
  } catch (e) {
    setSaError(e.message || "Could not list repositories.");
    setSaManualRepo(true);
  } finally {
    setSaReposLoading(false);
  }
}

function watchSaDeviceStatus() {
  stopSaDevicePoll();
  const tick = () => {
    saPollTimer = setTimeout(async () => {
      try {
        const statusPayload = await send("standalone.device_status", {});
        const sess = JSON.parse(statusPayload || "{}").session;
        if (!sess) {
          stopSaDevicePoll();
          setSaDeviceSession(null);
          return;
        }
        if (sess.status === "authorized") {
          stopSaDevicePoll();
          setSaDeviceSession(null);
          setSaToken(sess.token || "");
          setSaRefreshToken(sess.refreshToken || "");
          setSaAuthType("oauth");
          setSaStep(3);
          await loadSaRepos(sess.token || "", "oauth");
          return;
        }
        if (sess.status === "expired" || sess.status === "denied" || sess.status === "error") {
          stopSaDevicePoll();
          setSaDeviceSession(null);
          setSaError(sess.error || "Sign-in code expired. Try again.");
          return;
        }
        tick();
      } catch (e) {
        stopSaDevicePoll();
        setSaDeviceSession(null);
        setSaError(e.message || "Sign-in failed.");
      }
    }, 1000);
  };
  tick();
}

async function startSaDeviceFlow() {
  stopSaDevicePoll();
  setSaBusy(true);
  setSaError("");
  try {
    const payload = await send("standalone.device_start", {
      provider: saProvider(),
      baseUrl: saBaseUrl().trim(),
    });
    const sess = JSON.parse(payload || "{}");
    setSaDeviceSession(sess);
    if (sess.verificationUri && typeof chrome !== "undefined" && chrome.tabs?.create) {
      chrome.tabs.create({ url: sess.verificationUri });
    }
    watchSaDeviceStatus();
  } catch (e) {
    setSaError(e.message || "Could not start sign-in.");
  } finally {
    setSaBusy(false);
  }
}

async function switchBackendMode(mode) {
  stopSaDevicePoll();
  setSaDeviceSession(null);
  setSaPassword("");
  setSaPhrase("");
  setSaToken("");
  setSaRefreshToken("");
  setSaAuthType("");
  if (backendMode() === "standalone" && mode !== "standalone") {
    try { await send("standalone.lock", {}); } catch {}
    try { await send("standalone.device_cancel", {}); } catch {}
  }
  if (mode === "standalone") {
    await markOnboarded();
  }
  await updateSettings({ backendMode: mode });
  setBackendMode(mode);
  setSaError("");
  setSettingsOpen(false);
  await refresh(false);
}

async function waitForStandaloneUnlock(unlockPromise) {
  let done = false;
  const wrapped = unlockPromise.finally(() => {
    done = true;
  });
  wrapped.catch(() => {});

  const poll = (async () => {
    await new Promise((r) => setTimeout(r, 1500));
    while (!done) {
      try {
        const stPayload = await Promise.race([
          send("standalone.status", {}),
          timeout(3000, "status-timeout"),
        ]);
        const st = JSON.parse(stPayload || "{}");
        if (st.unlocked) {
          done = true;
          return JSON.stringify({
            unlocked: true,
            slug: st.slug,
            loaded: st.count,
            skipped: st.skipped,
            readOnly: true,
          });
        }
        if (!st.unlocking && st.unlockError) {
          done = true;
          throw new Error(st.unlockError);
        }
      } catch (err) {
        if (err && err.message && err.code !== "timeout" && err.message !== "status-timeout") {
          done = true;
          throw err;
        }
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    return wrapped;
  })();

  return Promise.race([
    wrapped,
    poll,
    timeout(90000, "Unlock timed out. Please try again."),
  ]);
}

async function unlockStandalone(ev) {
  ev?.preventDefault();
  stopSaDevicePoll();
  setSaBusy(true);
  setSaError("");
  const prevMode = backendMode();
  try {
    await updateSettings({
      backendMode: "standalone",
      standaloneConfig: {
        provider: saProvider(),
        repo: saRepo().trim(),
        branch: saBranch().trim() || "main",
        baseUrl: saBaseUrl().trim(),
        keepInSession: saKeepSession(),
      },
    });
    setBackendMode("standalone");
    const payload = await waitForStandaloneUnlock(
      send("standalone.unlock", {
        provider: saProvider(),
        repo: saRepo().trim(),
        branch: saBranch().trim() || "main",
        baseUrl: saBaseUrl().trim(),
        token: saToken().trim(),
        refreshToken: saRefreshToken(),
        phrase: saPhrase().trim(),
        masterPassword: saPassword(),
        keepInSession: saKeepSession(),
        rememberVault: saRememberVault(),
      })
    );
    const parsed = JSON.parse(payload || "{}");
    setSaSkipped(Number(parsed.skipped || 0));
    setSaToken("");
    setSaRefreshToken("");
    setSaPhrase("");
    setSaPassword("");
    setSaAddingNew(false);
    setSaStep(1);
    saveSaWizardState(null);
    await refresh(false);
  } catch (e) {
    if (prevMode !== "standalone") {
      await updateSettings({ backendMode: prevMode }).catch(() => {});
      setBackendMode(prevMode);
    }
    setSaPassword("");
    setSaError(e.message || "Unlock failed.");
  } finally {
    setSaBusy(false);
  }
}

function stopSaAccessPoll() {
  if (saAccessPollTimer) {
    clearInterval(saAccessPollTimer);
    saAccessPollTimer = null;
  }
}

async function cancelStandaloneApproval() {
  stopSaAccessPoll();
  setSaAccessCode("");
  setSaBusy(false);
  try { await send("standalone.cancel_access", {}); } catch {}
}

function startSaAccessUiPoll() {
  stopSaAccessPoll();
  let inFlight = false;
  saAccessPollTimer = setInterval(async () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const pollRaw = await send("standalone.access_status", {});
      const res = JSON.parse(pollRaw || "{}");
      if (res.status === "unlocked") {
        stopSaAccessPoll();
        setSaAccessCode("");
        setSaToken("");
        setSaRefreshToken("");
        setSaPassword("");
        setSaAddingNew(false);
        setSaStep(1);
        saveSaWizardState(null);
        await refresh(false);
      } else if (res.status === "expired") {
        stopSaAccessPoll();
        setSaAccessCode("");
        setSaError(t("saAccessExpired"));
      } else if (res.status === "denied") {
        stopSaAccessPoll();
        setSaAccessCode("");
        setSaError(t("saAccessDenied"));
      } else if (res.status === "error") {
        stopSaAccessPoll();
        setSaAccessCode("");
        setSaError(res.error || t("saAccessEnded"));
      } else if (res.status === "cancelled" || res.status === "none") {
        stopSaAccessPoll();
        setSaAccessCode("");
        setSaError(t("saAccessEnded"));
      }
    } catch (err) {
      stopSaAccessPoll();
      setSaAccessCode("");
      setSaError(err?.message || t("saAccessEnded"));
    } finally {
      inFlight = false;
    }
  }, 1500);
}

async function requestStandaloneApproval(ev) {
  ev?.preventDefault();
  stopSaDevicePoll();
  stopSaAccessPoll();
  setSaBusy(true);
  setSaError("");
  const prevMode = backendMode();
  try {
    await updateSettings({
      backendMode: "standalone",
      standaloneConfig: {
        provider: saProvider(),
        repo: saRepo().trim(),
        branch: saBranch().trim() || "main",
        baseUrl: saBaseUrl().trim(),
        keepInSession: saKeepSession(),
      },
    });
    setBackendMode("standalone");
    const raw = await send("standalone.request_access", {
      provider: saProvider(),
      repo: saRepo().trim(),
      branch: saBranch().trim() || "main",
      baseUrl: saBaseUrl().trim(),
      token: saToken(),
      authType: saAuthType(),
      masterPassword: saPassword(),
      keepInSession: saKeepSession(),
    });
    const started = JSON.parse(raw || "{}");
    const code = String(started.code || "");
    setSaPassword("");
    setSaAccessCode(code);
    setSaBusy(false);
    startSaAccessUiPoll();
  } catch (e) {
    if (prevMode !== "standalone") {
      await updateSettings({ backendMode: prevMode }).catch(() => {});
      setBackendMode(prevMode);
    }
    setSaAccessCode("");
    setSaPassword("");
    setSaError(e.message || "Could not send access request.");
    setSaBusy(false);
  }
}

function selectedRememberedVault() {
  const list = saRememberedList();
  const id = saSelectedVaultId();
  return list.find((v) => v.id === id) || list[0] || saRemembered();
}

async function unlockRemembered(ev) {
  ev?.preventDefault();
  setSaBusy(true);
  setSaError("");
  try {
    const target = selectedRememberedVault();
    const payload = await waitForStandaloneUnlock(
      send("standalone.unlock_remembered", {
        vaultId: target?.id || "",
        masterPassword: saPassword(),
        keepInSession: saKeepSession(),
      })
    );
    const parsed = JSON.parse(payload || "{}");
    setSaSkipped(Number(parsed.skipped || 0));
    setSaPassword("");
    await refresh(false);
  } catch (e) {
    setSaPassword("");
    setSaError(e.message || "Unlock failed.");
  } finally {
    setSaBusy(false);
  }
}

async function forgetStandaloneVault() {
  stopSaDevicePoll();
  setSaBusy(true);
  setSaError("");
  try {
    const target = selectedRememberedVault();
    const payload = await send("standalone.forget", { vaultId: target?.id || "" });
    const parsed = JSON.parse(payload || "{}");
    const list = Array.isArray(parsed.rememberedVaults) ? parsed.rememberedVaults : [];
    setSaRememberedList(list);
    const nextId = parsed.activeRememberedId || list[0]?.id || "";
    setSaSelectedVaultId(nextId);
    setSaRemembered(list.find((v) => v.id === nextId) || null);
    setSaPassword("");
    setSaPhrase("");
    setSaToken("");
    setSaRefreshToken("");
    setSaRepo("");
    setSaRepos([]);
    setSaAddingNew(false);
    setSaStep(1);
  } catch (e) {
    setSaError(e.message || "Could not forget vault.");
  } finally {
    setSaBusy(false);
  }
}

async function lockStandalone() {
  stopSaDevicePoll();
  try { await send("standalone.lock", {}); } catch {}
  setSaSkipped(0);
  setMatches([]);
  setSaAddingNew(false);
  setStatePersisted("locked");
}

// Flip the setting. The service worker listens for the storage change and
// registers/unregisters the inline content script (see background.js
// syncInlineScript). Takes effect on the next page load.
async function toggleInlineAutofill() {
  const next = await updateSettings({ inlineAutofill: !inlineAutofill() });
  setInlineAutofill(Boolean(next.inlineAutofill));
}

// Flip the clipboard-after-fill preference. Read by the service worker at
// fill time (background.js settingEnabled("copyTotp")).
async function toggleCopyTotp() {
  const next = await updateSettings({ copyTotp: !copyTotpEnabled() });
  setCopyTotpEnabled(Boolean(next.copyTotp));
}

async function toggleAutoSubmit() {
  const next = await updateSettings({ autoSubmit: !autoSubmitEnabled() });
  setAutoSubmitEnabled(Boolean(next.autoSubmit));
}

// Change the clipboard auto-clear choice (select). Honored by the SW
// offscreen copy, this popup's Firefox fallback, and the inline fallback.
function changeClipboardClear(ev) {
  const seconds = normalizeClearSeconds(ev.currentTarget.value);
  updateSettings({ clipboardClearSeconds: seconds }).then((next) =>
    setClipboardClear(normalizeClearSeconds(next.clipboardClearSeconds))
  );
}

async function togglePasskeys() {
  const next = await updateSettings({ enablePasskeys: !passkeysEnabled() });
  setPasskeysEnabled(Boolean(next.enablePasskeys));
  // The SW reverts the flag itself when registration fails (Firefox < 128);
  // re-read so the hint appears on the next render tick.
  setTimeout(async () => {
    const r = await chrome.storage.local.get(["passkeysWorldUnsupported"]);
    setPasskeysSupported(!r.passkeysWorldUnsupported);
    const cur = await getSettings();
    setPasskeysEnabled(Boolean(cur.enablePasskeys));
  }, 400);
}

// Flip the default-manager control. The service worker listens for the
// storage change and applies chrome.privacy (see background.js
// applyDefaultPasswordManager). Takes effect immediately.
async function toggleDefaultMgr() {
  const next = await updateSettings({ defaultPasswordManager: !defaultMgrEnabled() });
  setDefaultMgrEnabled(Boolean(next.defaultPasswordManager));
}

async function saveTetherRelays(raw) {
  setTetherRelaysText(raw);
  const relays = parseRelayList(raw);
  const next = await updateSettings({ tetherRelays: relays });
  setTetherRelaysText((next.tetherRelays || []).join(", "));
}

function openPairingTab() {
  chrome.tabs.create({ url: chrome.runtime.getURL("pairing.html") });
  window.close();
}

async function removeTetherPairing() {
  await new Promise((resolve) =>
    chrome.storage.local.remove(["tetherPairing", "tetherUnreachableStamps"], () => resolve()),
  );
  setTetherPairing(null);
  setTetherUnreachableStamps([]);
}

function PhonePairSection() {
  const paired = tetherPairing();
  return (
    <div class="settings-section">
      <div class="settings-section-title">{t("settingsSectionPhone")}</div>
      <div class="setting-row">
        <div class="setting-text">
          <div class="setting-name">{t("phonePairTitle")}</div>
          <div class="state-desc">{t("phonePairDesc")}</div>
          <Show when={paired}>
            <div class="state-desc tether-paired-since">
              {t("phonePairPaired", { date: new Date(paired.pairedAt || 0).toLocaleString() })}
              {" · "}
              {t("phonePairId", { id: (paired.pins?.pairing_id_b64 || "").slice(0, 8) })}
            </div>
          </Show>
        </div>
      </div>
      <label class="setting-row stacked">
        <div class="setting-text">
          <div class="setting-name">{t("relayUrlsTitle")}</div>
          <div class="state-desc">{t("relayUrlsDesc")}</div>
        </div>
        <input
          class="setting-select tether-relays-input"
          type="text"
          spellcheck={false}
          autocomplete="off"
          placeholder="wss://relay.example.com"
          value={tetherRelaysText()}
          onChange={(e) => void saveTetherRelays(e.currentTarget.value)}
          aria-label={t("relayUrlsTitle")}
        />
      </label>
      <div class="advanced-action-row">
        <button type="button" class="btn-secondary btn-sm" onClick={openPairingTab}>
          {t("phonePairBtn")}
        </button>
        <Show when={paired}>
          <button
            type="button"
            class="btn-secondary btn-sm"
            data-testid="tether-ping"
            disabled={tetherPingState() === "running"}
            onClick={() => void testTetherConnection()}
          >
            {t("phoneTestConnection")}
          </button>
          <button type="button" class="btn-secondary btn-sm" onClick={() => void removeTetherPairing()}>
            {t("phoneRemovePairing")}
          </button>
        </Show>
      </div>
      <Show when={paired && tetherPingState()}>
        <div
          class={["state-desc", { "pair-error": ["failed", "expired", "norelay"].includes(tetherPingState()) }]}
        >
          {t(`phonePing_${tetherPingState()}`)}
        </div>
      </Show>
      <Show when={paired && shouldSuggestRepair(tetherUnreachableStamps(), Date.now())}>
        <div class="state-desc pair-error" data-testid="tether-repair-prompt">
          {t("phoneRepairPrompt")}
        </div>
        <div class="advanced-action-row">
          <button
            type="button"
            class="btn-secondary btn-sm"
            data-testid="tether-repair-btn"
            onClick={openPairingTab}
          >
            {t("phoneRepairBtn")}
          </button>
        </div>
      </Show>
    </div>
  );
}

function App() {
  // Reads all three gates so boot-order and toggle flips re-probe.
  createEffect(
    () => [settingsOpen(), passkeysEnabled(), passkeysSupported()],
    ([open, enabled, supported]) => {
      if (open && enabled && supported) void refreshPasskeyDiagnostics();
    },
  );

  onSettled(() => {
    let scrollSaveTimer = null;
    const saveScroll = () => {
      if (!uiRestored) return;
      if (state() === "ready" || settingsOpen()) {
        savePopupUiState({ scrollY: window.scrollY || 0 });
      }
    };
    const onScroll = () => {
      clearTimeout(scrollSaveTimer);
      scrollSaveTimer = setTimeout(saveScroll, 100);
    };
    const onPageHide = () => {
      clearTimeout(scrollSaveTimer);
      saveScroll();
    };
    window.addEventListener("scroll", onScroll, { passive: true });
    window.addEventListener("pagehide", onPageHide);
    return () => {
      clearTimeout(scrollSaveTimer);
      window.removeEventListener("scroll", onScroll);
      window.removeEventListener("pagehide", onPageHide);
    };
  });

  return (
    <div class="baluard-popup">
      {/* Brand styling using modern CSS custom properties and native nesting.
          Dark Mode is the default. Light Mode overrides via prefers-color-scheme media query. */}
      <style>{popupCss}</style>

      <div class="popup-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <svg class="brand-logo" width="18" height="18" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg">
            <defs>
              <linearGradient id="pop-shackle" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stop-color="#ded8fc" />
                <stop offset="100%" stop-color="#cfc6f9" />
              </linearGradient>
              <linearGradient id="pop-body" x1="20%" y1="0%" x2="80%" y2="100%">
                <stop offset="0%" stop-color="#c5f279" />
                <stop offset="50%" stop-color="#b3e55c" />
                <stop offset="100%" stop-color="#9dce47" />
              </linearGradient>
            </defs>
            <path d="M 172 205 V 150 C 172 103 209 66 256 66 C 303 66 340 103 340 150 V 205 H 294 V 150 C 294 128 277 111 256 111 C 235 111 218 128 218 150 V 205 Z" fill="url(#pop-shackle)" />
            <path d="M 136 205 H 184 V 228 H 228 V 205 H 284 V 228 H 328 V 205 H 376 C 384 205 388 209 388 217 V 405 C 388 424 374 438 355 438 H 157 C 138 438 124 424 124 405 V 217 C 124 209 128 205 136 205 Z" fill="url(#pop-body)" />
            <path d="M317.8351477449456 361.56298600311044Q317.8351477449456 347.19284603421465 304.98911353032656 337.6127527216174L281.6920684292379 320.4121306376361L295.6267496111975 309.5256609642302Q303.02954898911355 303.646967340591 303.02954898911355 294.50233281493Q303.02954898911355 280.56765163297047 288.8771384136858 272.07620528771383Q276.68429237947123 264.89113530326597 262.0964230171073 264.89113530326597Q248.59720062208396 264.89113530326597 226.82426127527214 273.38258164852255Q211.800933125972 279.04354587869364 203.09175738724727 282.3094867807154Q194.38258164852255 285.5754276827372 191.98755832037324 286.01088646967344V291.0186625194401Q205.05132192846034 296.8973561430793 205.05132192846034 315.6220839813375V377.45723172628306Q205.05132192846034 383.9891135303266 199.17262830482113 394.0046656298601L193.51166407465007 403.8024883359254V408.37480559875587Q202.00311041990668 404.67340590979785 204.18040435458786 404.0202177293935Q208.09953343701397 402.27838258164854 216.3732503888025 402.27838258164854Q223.12286158631414 402.27838258164854 237.71073094867805 405.3265940902022Q252.29860031104198 408.37480559875587 259.04821150855366 408.37480559875587Q276.248833592535 408.37480559875587 296.27993779160187 393.78693623639197Q317.8351477449456 377.8926905132193 317.8351477449456 361.56298600311044ZM278.6438569206843 294.50233281493Q278.6438569206843 302.99377916018665 269.71695178849143 311.9206842923795Q264.7091757387247 316.9284603421462 250.3390357698289 325.2021772939347Q244.67807153965785 328.4681181959565 240.3234836702955 331.40746500777607Q235.96889580093313 334.3468118195957 232.92068429237946 336.74183514774495Q232.48522550544322 336.3063763608087 231.61430793157075 336.3063763608087Q231.61430793157075 336.3063763608087 229.43701399688956 336.74183514774495L229.00155520995332 319.5412130637636L228.7838258164852 302.1228615863142Q228.34836702954897 290.58320373250393 238.14618973561429 282.3094867807154Q247.50855365474337 274.68895800933126 259.04821150855366 274.68895800933126Q262.9673405909798 274.68895800933126 266.55987558320373 276.3219284603422Q270.15241057542767 277.95489891135304 272.7651632970451 280.67651632970455Q275.3779160186625 283.398133748056 277.01088646967344 286.99066874027994Q278.6438569206843 290.58320373250393 278.6438569206843 294.50233281493ZM288.4416796267496 372.8849144634526Q288.4416796267496 382.4650077760498 279.29704510108866 389.8678071539658Q269.93468118195955 397.48833592534993 260.57231726283044 397.48833592534993Q244.2426127527216 397.48833592534993 236.18662519440124 383.5536547433904Q229.43701399688956 372.23172628304826 229.43701399688956 354.81337480559876Q229.43701399688956 351.76516329704515 240.5412130637636 344.144634525661Q251.86314152410574 336.74183514774495 255.78227060653188 336.74183514774495Q262.7496111975116 336.74183514774495 275.59564541213064 351.1119751166408Q288.4416796267496 365.6998444790047 288.4416796267496 372.8849144634526Z" fill="#091315" />
          </svg>
          <strong class="brand-title">{t("title")}</strong>
        </div>
        <div class="header-actions">
          <Show when={backendMode() === "standalone"}>
            <span class="vault-badge">{t("saBadge")}</span>
          </Show>
          <Show when={backendMode() === "standalone" && state() === "ready"}>
            <button class="btn-icon" onClick={lockStandalone} title={t("saLockWipe")} aria-label={t("saLockWipe")}>
              <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </button>
          </Show>
          <Show when={activeVault()}>
            <span class="vault-badge">{t("activeVault")}: {activeVault()}</span>
          </Show>
          <Show when={!settingsOpen()}>
            <button class="btn-icon" onClick={() => updateSettingsOpen(true)} title={t("settings")} aria-label={t("settings")}>
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <circle cx="12" cy="12" r="3" />
                <path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.09a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.09a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.09a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z" />
              </svg>
            </button>
          </Show>
        </div>
      </div>

      {/* Settings view (replaces the state views; back link returns home) */}
      <Show when={settingsOpen()}>
        <div class="settings-header">
          <button type="button" class="back-link" onClick={() => updateSettingsOpen(false)}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="15 18 9 12 15 6" />
            </svg>
            <span>{t("back")}</span>
          </button>
        </div>

        <div class="settings-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            class={`settings-tab ${settingsTab() === "general" ? "on" : ""}`}
            aria-selected={settingsTab() === "general"}
            onClick={() => setSettingsTab("general")}
          >
            {t("settingsTabGeneral")}
          </button>
          <button
            type="button"
            role="tab"
            class={`settings-tab ${settingsTab() === "sync" ? "on" : ""}`}
            aria-selected={settingsTab() === "sync"}
            onClick={() => setSettingsTab("sync")}
          >
            {t("settingsTabSync")}
          </button>
        </div>

        <Show when={settingsTab() === "sync"}>
        <div class="settings-section">
          <div class="settings-section-title">{t("settingsSectionConnection")}</div>
          <label class="setting-row stacked">
            <div class="setting-text">
              <div class="setting-name">{t("saConnectModeTitle")}</div>
              <div class="state-desc">{t("saConnectModeDesc")}</div>
            </div>
            <select
              class="setting-select"
              value={backendMode()}
              onChange={(e) => switchBackendMode(e.currentTarget.value)}
              aria-label={t("saConnectModeAria")}
            >
              <option value="native">{t("saConnectModeNative")}</option>
              <option value="standalone">{t("saConnectModeStandalone")}</option>
            </select>
          </label>
        </div>

        <PhonePairSection />

        </Show>

        <Show when={settingsTab() === "general"}>
        <div class="settings-section">
          <div class="settings-section-title">{t("settingsSectionAutofill")}</div>
          <label class="setting-row">
            <div class="setting-text">
              <div class="setting-name">{t("inlineAutofillTitle")}</div>
              <div class="state-desc">{t("inlineAutofillDesc")}</div>
            </div>
            <span class={`toggle ${inlineAutofill() ? "on" : ""}`}>
              <input
                type="checkbox"
                checked={inlineAutofill()}
                onChange={toggleInlineAutofill}
                aria-label={t("inlineAutofillTitle")}
              />
              <span class="toggle-knob" aria-hidden="true"></span>
            </span>
          </label>
          <label class="setting-row">
            <div class="setting-text">
              <div class="setting-name">{t("copyTotpTitle")}</div>
              <div class="state-desc">{t("copyTotpDesc")}</div>
            </div>
            <span class={`toggle ${copyTotpEnabled() ? "on" : ""}`}>
              <input
                type="checkbox"
                checked={copyTotpEnabled()}
                onChange={toggleCopyTotp}
                aria-label={t("copyTotpTitle")}
              />
              <span class="toggle-knob" aria-hidden="true"></span>
            </span>
          </label>
          <label class="setting-row">
            <div class="setting-text">
              <div class="setting-name">{t("autoSubmitTitle")}</div>
              <div class="state-desc">{t("autoSubmitDesc")}</div>
            </div>
            <span class={`toggle ${autoSubmitEnabled() ? "on" : ""}`}>
              <input
                type="checkbox"
                checked={autoSubmitEnabled()}
                onChange={toggleAutoSubmit}
                aria-label={t("autoSubmitTitle")}
              />
              <span class="toggle-knob" aria-hidden="true"></span>
            </span>
          </label>
          <label class="setting-row">
            <div class="setting-text">
              <div class="setting-name">{t("passkeysTitle")}</div>
              <div class="state-desc">
                {passkeysSupported() ? t("passkeysDesc") : t("passkeysUnsupported")}
              </div>
            </div>
            <span class={`toggle ${passkeysEnabled() ? "on" : ""}`}>
              <input
                type="checkbox"
                checked={passkeysEnabled()}
                disabled={!passkeysSupported()}
                onChange={togglePasskeys}
                aria-label={t("passkeysTitle")}
              />
              <span class="toggle-knob" aria-hidden="true"></span>
            </span>
          </label>
          <Show when={defaultMgrAvailable}>
            <label class="setting-row">
              <div class="setting-text">
                <div class="setting-name">{t("defaultMgrTitle")}</div>
                <div class="state-desc">{t("defaultMgrDesc")}</div>
              </div>
              <span class={`toggle ${defaultMgrEnabled() ? "on" : ""}`}>
                <input
                  type="checkbox"
                  checked={defaultMgrEnabled()}
                  onChange={toggleDefaultMgr}
                  aria-label={t("defaultMgrTitle")}
                />
                <span class="toggle-knob" aria-hidden="true"></span>
              </span>
            </label>
          </Show>
        </div>

        <div class="settings-section">
          <div class="settings-section-title">{t("settingsSectionSecurity")}</div>
          <label class="setting-row">
            <div class="setting-text">
              <div class="setting-name">{t("clipboardClearTitle")}</div>
              <div class="state-desc">{t("clipboardClearDesc")}</div>
            </div>
            <select
              class="setting-select"
              value={clipboardClear()}
              onChange={changeClipboardClear}
              aria-label={t("clipboardClearTitle")}
            >
              <option value="10">{t("clear10")}</option>
              <option value="30">{t("clear30")}</option>
              <option value="60">{t("clear60")}</option>
              <option value="120">{t("clear120")}</option>
              <option value="0">{t("clearNever")}</option>
            </select>
          </label>
        </div>

        <details class="advanced-panel">
          <summary>
            <span>{t("settingsSectionAdvanced")}</span>
            <svg class="advanced-chevron" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="6 9 12 15 18 9" />
            </svg>
          </summary>
          <div class="advanced-panel-body">
            <Show when={passkeysEnabled() && passkeysSupported()}>
              <div class="pk-diag">
                <div
                  class={`pk-diag-status ${
                    pkProbe()
                      ? pkProbe().shadow
                        ? "pk-diag-warn"
                        : pkProbe().wrap
                          ? "pk-diag-ok"
                          : ""
                      : ""
                  }`}
                >
                  {pkProbe()
                    ? pkProbe().shadow
                      ? `⚠ ${t("pkDiagShadow")}`
                      : pkProbe().wrap
                        ? `✓ ${t("pkDiagOk")}`
                        : t("pkDiagInactive")
                    : t("pkDiagNoTab")}
                </div>
                <Show when={pkDiag()}>
                  <div class="pk-diag-meta">
                    {pkDiag().registered?.length ?? 0}/2 {t("pkDiagScripts")} — v{""}
                    {pkDiag().versions?.extension ?? "—"}, NMH {pkDiag().versions?.nmh ?? "—"}
                    {pkDiag().versions?.proto ? `, proto ${pkDiag().versions.proto}` : ""}
                  </div>
                  <Show when={(pkDiag().pkTrail?.length ?? 0) > 0}>
                    <details class="pk-diag-trail">
                      <summary>{t("pkDiagTrail")}</summary>
                      <For each={pkDiag().pkTrail}>
                        {(entry) => <div class="pk-diag-trail-row">{entry}</div>}
                      </For>
                    </details>
                  </Show>
                </Show>
                <button
                  type="button"
                  class="btn-secondary btn-sm"
                  onClick={() => void refreshPasskeyDiagnostics()}
                >
                  {t("pkDiagRecheck")}
                </button>
              </div>
            </Show>
            <div class="advanced-action-row">
              <div class="setting-name">{t("settingsShowWelcome")}</div>
              <div class="state-desc">{t("settingsShowWelcomeDesc")}</div>
              <button
                type="button"
                class="btn-secondary btn-sm"
                onClick={showWelcomeGuide}
              >
                {t("settingsShowWelcome")}
              </button>
            </div>
          </div>
        </details>

        </Show>

        <button class="btn-secondary" onClick={() => updateSettingsOpen(false)}>{t("back")}</button>
      </Show>

      <Show when={!settingsOpen()}>
      <Show when={state() === "loading"}>
        <div class="state-block">
          <div class="state-desc">{t("loading")}</div>
        </div>
      </Show>

      {/* First-run welcome (one-time) */}
      <Show when={state() === "welcome"}>
        <div class="welcome-hero">
          <div class="welcome-title">{t("welcome")}</div>
          <div class="state-desc">{t("welcomeDesc")}</div>
        </div>
        <div class="choice-cards">
          <button type="button" onClick={dismissWelcome} class="choice-card choice-card--primary">
            <div class="choice-card-header">
              <span class="choice-card-title">{t("welcomePathAppTitle")}</span>
              <span class="choice-badge">{t("welcomePathAppBadge")}</span>
            </div>
            <div class="choice-card-desc">{t("welcomePathAppDesc")}</div>
          </button>
          <button type="button" onClick={() => switchBackendMode("standalone")} class="choice-card">
            <div class="choice-card-header">
              <span class="choice-card-title">{t("welcomePathBrowserTitle")}</span>
            </div>
            <div class="choice-card-desc">{t("welcomePathBrowserDesc")}</div>
          </button>
        </div>
        <a href={DOWNLOAD_URL} target="_blank" rel="noopener" class="welcome-footer-link">{t("welcomeNeedApp")}</a>
      </Show>

      {/* Not paired: step-by-step onboarding */}
      <Show when={state() === "not-paired"}>
        <div class="settings-header">
          <button type="button" class="back-link" onClick={showWelcomeGuide}>
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <polyline points="15 18 9 12 15 6" />
            </svg>
            <span>{t("back")}</span>
          </button>
        </div>
        <div class="state-block">
          <div class="state-title">{t("notPaired")}</div>
          <div class="state-desc">{t("notPairedIntro")}</div>
          <ol class="guide-list">
            <li>{t("step1")}</li>
            <li>{t("step2")}</li>
            <li>{t("step3")}</li>
          </ol>
          <label class="pair-code-label" for="pair-code-input">{t("pairCodeLabel")}</label>
          <input
            id="pair-code-input"
            class="pair-code-input"
            type="text"
            autocomplete="off"
            autocorrect="off"
            spellcheck="false"
            maxlength="8"
            placeholder={t("pairCodePlaceholder")}
            value={pairCode()}
            onInput={(e) =>
              setPairCode(e.currentTarget.value.toUpperCase().replace(/[^A-Z0-9]/g, ""))
            }
          />
        </div>
        <button onClick={connect} class="btn-primary" disabled={!pairCode()}>{t("connectCta")}</button>
        <button onClick={() => switchBackendMode("standalone")} class="btn-secondary">{t("saUseWithoutApp")}</button>
        <a href={DOWNLOAD_URL} target="_blank" rel="noopener" class="welcome-footer-link">{t("welcomeNeedApp")}</a>
      </Show>

      <Show when={state() === "connecting"}>
        <StateBlock title={t("connect")} desc={t("connectDesc")} class="" />
      </Show>

      {/* Daemon states: friendly + actionable */}
      <Show when={state() === "no-daemon"}>
        <StateBlock title={t("appRequired")} desc={t("appRequiredDesc")} class="danger" />
        <button onClick={() => refresh(false)} class="btn-primary">{t("retry")}</button>
        <button onClick={() => switchBackendMode("standalone")} class="btn-secondary">{t("saUseWithoutApp")}</button>
        <a href={DOWNLOAD_URL} target="_blank" rel="noopener" class="welcome-footer-link">{t("downloadApp")}</a>
      </Show>

      <Show when={state() === "locked" && backendMode() !== "standalone"}>
        <StateBlock title={t("locked")} desc={t("lockedDesc")} class="danger" />
        <button onClick={() => refresh(false)} class="btn-primary">{t("retry")}</button>
        <button onClick={() => switchBackendMode("standalone")} class="btn-secondary">{t("saUseWithoutApp")}</button>
      </Show>

      <Show when={state() === "locked" && backendMode() === "standalone"}>
        <Show when={saRememberedList().length > 0 && !saAddingNew()}>
          {(() => {
            const current = () => selectedRememberedVault();
            const hostName = (p) =>
              p === "github"
                ? "GitHub"
                : p === "gitlab"
                  ? "GitLab"
                  : p === "bitbucket"
                    ? "Bitbucket"
                    : "Codeberg";
            return (
              <form class="state-block" onSubmit={unlockRemembered} style="display:flex;flex-direction:column;gap:8px;">
                <div class="state-title">{t("saRememberedTitle", { name: current()?.slug || current()?.repo })}</div>
                <Show when={saRememberedList().length > 1}>
                  <select
                    class="search-input"
                    aria-label={t("saRememberedChoose")}
                    value={current()?.id || ""}
                    onChange={(e) => {
                      setSaSelectedVaultId(e.currentTarget.value);
                      setSaPassword("");
                      setSaError("");
                    }}
                  >
                    <For each={saRememberedList()}>
                      {(v) => (
                        <option value={v.id}>
                          {v.slug || v.repo} ({hostName(v.provider)} - {v.repo})
                        </option>
                      )}
                    </For>
                  </select>
                </Show>
                <div class="state-desc">
                  {t("saRememberedDesc", { host: hostName(current()?.provider), repo: current()?.repo })}
                </div>
                <input
                  class="search-input"
                  type="password"
                  placeholder={t("saMasterPasswordPlaceholder")}
                  value={saPassword()}
                  onInput={(e) => setSaPassword(e.currentTarget.value)}
                  required
                  autofocus
                />

                <Show when={saError()}>
                  <div class="state-desc" style="color:#f87171;">{saError()}</div>
                </Show>
                <button type="submit" class="btn-primary" disabled={saBusy()}>
                  <Show when={saBusy()} fallback={t("saUnlockVault")}>
                    <BaluardSpinner size={15} />
                    <span>{t("saUnlocking")}</span>
                  </Show>
                </button>
                <button
                  type="button"
                  class="btn-secondary"
                  disabled={saBusy()}
                  onClick={() => {
                    setSaError("");
                    setSaPassword("");
                    setSaPhrase("");
                    setSaToken("");
                    setSaRefreshToken("");
                    setSaRepo("");
                    setSaRepos([]);
                    setSaStep(1);
                    setSaAddingNew(true);
                  }}
                >
                  {t("saAddAnotherVault")}
                </button>
                <button type="button" class="btn-secondary" onClick={forgetStandaloneVault} disabled={saBusy()}>
                  {t("saForgetVault")}
                </button>
                <button type="button" class="btn-secondary" onClick={() => switchBackendMode("native")}>
                  {t("saSwitchToApp")}
                </button>
              </form>
            );
          })()}
        </Show>

        <Show when={saRememberedList().length === 0 || saAddingNew()}>
          <div class="state-block" style="display:flex;flex-direction:column;gap:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <div class="state-title">{t("saConnectTitle")}</div>
              <span class="vault-badge">{t("saStepOf", { step: saStep() })}</span>
            </div>

            <Show when={saStep() === 1}>
              <div class="state-desc">{t("saStep1Desc")}</div>
              <div class="sa-provider-list" role="radiogroup" aria-label={t("saProviderAria")}>
                <For each={[
                  { id: "github", label: "GitHub", hint: () => t("saProviderGithubHint") },
                  { id: "gitlab", label: "GitLab", hint: () => t("saProviderGitlabHint") },
                  { id: "bitbucket", label: "Bitbucket", hint: () => t("saProviderBitbucketHint") },
                  { id: "codeberg", label: "Codeberg", hint: () => t("saProviderCodebergHint") },
                ]}>
                  {(host) => {
                    const selected = () => saProvider() === host.id;
                    return (
                      <button
                        type="button"
                        role="radio"
                        aria-checked={selected()}
                        class={`sa-provider-option ${selected() ? "is-selected" : ""}`}
                        onClick={() => {
                          setSaProvider(host.id);
                          setSaShowTokenInput(!supportsDeviceFlow(host.id));
                          setSaError("");
                        }}
                      >
                        <span class="sa-provider-meta">
                          <span>{host.label}</span>
                          <span class="sa-provider-hint">{host.hint()}</span>
                        </span>
                        <span class="sa-provider-check" aria-hidden="true">
                          <Show when={selected()}>
                            <svg width="12" height="12" viewBox="0 0 16 16" fill="none">
                              <path
                                d="M3.5 8.5L6.5 11.5L12.5 4.5"
                                stroke="currentColor"
                                stroke-width="2.2"
                                stroke-linecap="round"
                                stroke-linejoin="round"
                              />
                            </svg>
                          </Show>
                        </span>
                      </button>
                    );
                  }}
                </For>
              </div>
              <details
                class="sa-advanced-details"
                open={saAdvanced()}
                onToggle={(e) => setSaAdvanced(e.currentTarget.open)}
              >
                <summary>{t("saShowAdvanced")}</summary>
                <div class="sa-advanced-body">
                  <input
                    class="search-input"
                    type="url"
                    placeholder={t("saCustomApiPlaceholder")}
                    value={saBaseUrl()}
                    onInput={(e) => setSaBaseUrl(e.currentTarget.value)}
                  />
                </div>
              </details>
              <button
                type="button"
                class="btn-primary"
                onClick={() => {
                  setSaError("");
                  setSaShowTokenInput(!supportsDeviceFlow(saProvider()));
                  setSaStep(2);
                }}
              >
                {t("saContinue")}
              </button>
              <Show when={saRememberedList().length > 0}>
                <button
                  type="button"
                  class="btn-secondary"
                  onClick={() => {
                    setSaError("");
                    saveSaWizardState(null);
                    setSaAddingNew(false);
                  }}
                >
                  {t("saBackToSaved")}
                </button>
              </Show>
              <button type="button" class="btn-secondary" onClick={() => switchBackendMode("native")}>
                {saRememberedList().length === 0 ? t("saUseDesktopAppInstead") : t("saSwitchToApp")}
              </button>
              <Show when={saRememberedList().length === 0}>
                <button type="button" class="btn-ghost btn-sm" onClick={showWelcomeGuide}>
                  {t("back")}
                </button>
              </Show>
            </Show>

            <Show when={saStep() === 2}>
              <div class="state-desc">
                {t("saStep2Desc", {
                  host:
                    saProvider() === "github"
                      ? "GitHub"
                      : saProvider() === "gitlab"
                        ? "GitLab"
                        : saProvider() === "bitbucket"
                          ? "Bitbucket"
                          : "Codeberg",
                })}
              </div>
              <Show when={supportsDeviceFlow(saProvider()) && !saDeviceSession()}>
                <button type="button" class="btn-primary" onClick={startSaDeviceFlow} disabled={saBusy()}>
                  <Show
                    when={saBusy()}
                    fallback={t("saSignInWith", {
                      host: saProvider() === "github" ? "GitHub" : "GitLab",
                    })}
                  >
                    <BaluardSpinner size={15} />
                    <span>{t("saStartingSignIn")}</span>
                  </Show>
                </button>
              </Show>
              <Show when={saDeviceSession()}>
                <div class="state-block" style="padding:10px;border:1px solid var(--border);border-radius:8px;text-align:center;display:flex;flex-direction:column;gap:6px;">
                  <div class="state-desc">{t("saDeviceCodePrompt")}</div>
                  <div style="font-family:monospace;font-size:20px;font-weight:700;letter-spacing:2px;user-select:all;">
                    {saDeviceSession().userCode}
                  </div>
                  <button
                    type="button"
                    class="btn-secondary"
                    style="font-size:11px;padding:4px 8px;"
                    onClick={() => {
                      navigator.clipboard?.writeText(saDeviceSession().userCode).catch(() => {});
                    }}
                  >
                    {t("saCopyCode")}
                  </button>
                  <div class="sa-waiting-approval" role="status" aria-live="polite">
                    <BaluardSpinner size={14} />
                    <span>{t("saWaitingApproval")}</span>
                  </div>
                </div>
              </Show>
              <Show when={supportsDeviceFlow(saProvider()) && !saDeviceSession()}>
                <button
                  type="button"
                  class="btn-secondary"
                  style="font-size:11px;padding:4px 8px;align-self:flex-start;"
                  onClick={() => setSaShowTokenInput(!saShowTokenInput())}
                >
                  {saShowTokenInput() ? t("saHideTokenInput") : t("saPasteToken")}
                </button>
              </Show>
              <Show when={saShowTokenInput() || !supportsDeviceFlow(saProvider())}>
                <input
                  class="search-input"
                  type="password"
                  placeholder={saProvider() === "bitbucket" ? "email:token" : t("saTokenPlaceholder")}
                  value={saToken()}
                  onInput={(e) => setSaToken(e.currentTarget.value)}
                />
                <button
                  type="button"
                  class="btn-primary"
                  disabled={!saToken().trim()}
                  onClick={async () => {
                    setSaRefreshToken("");
                    setSaAuthType("pat");
                    setSaStep(3);
                    await loadSaRepos("", "pat");
                  }}
                >
                  {t("saContinue")}
                </button>
              </Show>
              <Show when={saError()}>
                <div class="state-desc" style="color:#f87171;">{saError()}</div>
              </Show>
              <button
                type="button"
                class="btn-secondary"
                onClick={() => {
                  stopSaDevicePoll();
                  setSaDeviceSession(null);
                  send("standalone.device_cancel", {}).catch(() => {});
                  setSaError("");
                  setSaStep(1);
                }}
              >
                {t("back")}
              </button>
            </Show>

            <Show when={saStep() === 3}>
              <div class="state-desc">{t("saStep3Desc")}</div>
              <Show when={saReposLoading()}>
                <div class="sa-repos-loading" role="status" aria-live="polite">
                  <BaluardSpinner size={18} />
                  <span>{t("saLoadingVaults")}</span>
                </div>
              </Show>
              <Show when={!saReposLoading() && saRepos().length === 0 && !saError()}>
                <div class="state-desc">{t("saNoVaultsFound")}</div>
              </Show>
              <Show when={!saReposLoading() && !saManualRepo() && saRepos().length > 0}>
                <div class="matches-list" style="max-height:190px;overflow-y:auto;display:flex;flex-direction:column;gap:4px;">
                  <For each={saRepos()}>
                    {(r) => (
                      <button
                        type="button"
                        class="btn-secondary"
                        style="display:flex;justify-content:space-between;align-items:center;text-align:left;padding:8px 10px;"
                        onClick={() => {
                          const branch = r.defaultBranch || "main";
                          setSaRepo(r.fullName);
                          setSaBranch(branch);
                          setSaError("");
                          saveSaWizardState({ step: 4, repo: r.fullName, branch });
                          setSaStep(4);
                        }}
                      >
                        <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">{r.fullName}</span>
                        <Show when={r.isVault}>
                          <span class="vault-badge" style="flex-shrink:0;">{t("saVaultChip")}</span>
                        </Show>
                      </button>
                    )}
                  </For>
                </div>
              </Show>
              <button
                type="button"
                class="btn-secondary"
                style="font-size:11px;padding:4px 8px;align-self:flex-start;"
                onClick={() => setSaManualRepo(!saManualRepo())}
              >
                {saManualRepo() ? t("saChooseFromList") : t("saEnterRepoManually")}
              </button>
              <Show when={saManualRepo()}>
                <input
                  class="search-input"
                  type="text"
                  placeholder={t("saManualRepoPlaceholder")}
                  value={saRepo()}
                  onInput={(e) => setSaRepo(e.currentTarget.value)}
                />
                <input
                  class="search-input"
                  type="text"
                  placeholder={t("saManualBranchPlaceholder")}
                  value={saBranch()}
                  onInput={(e) => setSaBranch(e.currentTarget.value)}
                />
                <button
                  type="button"
                  class="btn-primary"
                  disabled={!saRepo().trim()}
                  onClick={() => {
                    setSaError("");
                    saveSaWizardState({
                      step: 4,
                      repo: saRepo().trim(),
                      branch: saBranch().trim() || "main",
                    });
                    setSaStep(4);
                  }}
                >
                  {t("saContinue")}
                </button>
              </Show>
              <Show when={saError()}>
                <div class="state-desc" style="color:#f87171;">{saError()}</div>
              </Show>
              <button
                type="button"
                class="btn-secondary"
                onClick={() => {
                  setSaError("");
                  saveSaWizardState(null);
                  setSaStep(2);
                }}
              >
                {t("back")}
              </button>
            </Show>

            <Show when={saStep() === 4}>
              <Show
                when={saProvider() === "github" && !saUsePhrase()}
                fallback={
                  <form onSubmit={unlockStandalone} style="display:flex;flex-direction:column;gap:8px;">
                    <div class="state-desc">
                      {t("saStep4UnlockPrefix")} <strong>{saRepo()}</strong>
                    </div>
                    <input
                      class="search-input"
                      type="password"
                      placeholder={t("saPhrasePlaceholder")}
                      value={saPhrase()}
                      onInput={(e) => setSaPhrase(e.currentTarget.value)}
                      required
                    />
                    <input
                      class="search-input"
                      type="password"
                      placeholder={t("saMasterPasswordPlaceholder")}
                      value={saPassword()}
                      onInput={(e) => setSaPassword(e.currentTarget.value)}
                      required
                    />
                    <label style="display:flex;align-items:center;gap:6px;font-size:12px;">
                      <input type="checkbox" checked={saRememberVault()} onChange={(e) => setSaRememberVault(e.currentTarget.checked)} />
                      {t("saRememberVaultLabel")}
                    </label>
                    <div class="state-desc" style="font-size:11px;margin-top:-4px;">
                      {t("saRememberVaultHint")}
                    </div>

                    <Show when={saError()}>
                      <div class="state-desc" style="color:#f87171;">{saError()}</div>
                    </Show>
                    <button type="submit" class="btn-primary" disabled={saBusy()}>
                      <Show when={saBusy()} fallback={t("saUnlockVault")}>
                        <BaluardSpinner size={15} />
                        <span>{t("saUnlocking")}</span>
                      </Show>
                    </button>
                    <Show when={saProvider() === "github"}>
                      <button
                        type="button"
                        class="btn-secondary"
                        onClick={() => {
                          setSaError("");
                          setSaUsePhrase(false);
                        }}
                      >
                        {t("saApproveFromDevice")}
                      </button>
                    </Show>
                    <button
                      type="button"
                      class="btn-secondary"
                      onClick={() => {
                        setSaError("");
                        saveSaWizardState(null);
                        setSaStep(3);
                        if (saRepos().length === 0 && saToken()) {
                          void loadSaRepos(saToken(), saAuthType());
                        }
                      }}
                    >
                      {t("back")}
                    </button>
                  </form>
                }
              >
                <Show
                  when={saAccessCode()}
                  fallback={
                    <form onSubmit={requestStandaloneApproval} style="display:flex;flex-direction:column;gap:8px;">
                      <div class="state-desc">
                        {t("saAccessDesc", { repo: saRepo() })}
                      </div>
                      <input
                        class="search-input"
                        type="password"
                        placeholder={t("saMasterPasswordPlaceholder")}
                        value={saPassword()}
                        onInput={(e) => setSaPassword(e.currentTarget.value)}
                        required
                      />
                      <div class="state-desc" style="font-size:11px;opacity:0.85;">
                        {t("saAccessRiskNotice")}
                      </div>
                      <Show when={saError()}>
                        <div class="state-desc" style="color:#f87171;">{saError()}</div>
                      </Show>
                      <button type="submit" class="btn-primary" disabled={saBusy()}>
                        <Show when={saBusy()} fallback={t("saRequestApproval")}>
                          <BaluardSpinner size={15} />
                          <span>{t("saSendingRequest")}</span>
                        </Show>
                      </button>
                      <button
                        type="button"
                        class="btn-secondary"
                        onClick={() => {
                          setSaError("");
                          setSaUsePhrase(true);
                        }}
                      >
                        {t("saUsePhraseInstead")}
                      </button>
                      <button
                        type="button"
                        class="btn-secondary"
                        onClick={() => {
                          setSaError("");
                          saveSaWizardState(null);
                          setSaStep(3);
                          if (saRepos().length === 0 && saToken()) {
                            void loadSaRepos(saToken(), saAuthType());
                          }
                        }}
                      >
                        {t("back")}
                      </button>
                    </form>
                  }
                >
                  <div style="display:flex;flex-direction:column;gap:8px;">
                    <div class="state-desc">
                      {t("saEnterCodeOnDevice")}
                    </div>
                    <div style="font-family:monospace;font-size:20px;font-weight:700;letter-spacing:0.15em;text-align:center;padding:10px;border-radius:8px;background:rgba(255,255,255,0.06);">
                      {saAccessCode().slice(0, 4)}-{saAccessCode().slice(4)}
                    </div>
                    <div class="state-desc" style="font-size:11px;text-align:center;">
                      {t("saWaitingApprovalExpires")}
                    </div>
                    <button type="button" class="btn-secondary" onClick={cancelStandaloneApproval}>
                      {t("saCancel")}
                    </button>
                  </div>
                </Show>
              </Show>
            </Show>
          </div>
        </Show>
      </Show>

      <Show when={state() === "version-skew"}>
        <StateBlock title={t("versionSkew")} desc={t("versionSkewDesc")} class="danger" />
        <a href={DOWNLOAD_URL} target="_blank" rel="noopener" class="link-btn btn-primary">{t("updateApp")}</a>
        <button
          class="btn-secondary"
          onClick={async () => {
            // A ping is the only verb allowed to reconnect a skewed port;
            // after the desktop app updates, the handshake clears the skew.
            try { await send("ping", {}); } catch {}
            setState("loading");
            await boot();
          }}
        >
          {t("retry")}
        </button>
      </Show>

      <Show when={state() === "ready"}>
        <Show when={backendMode() === "standalone" && saSkipped() > 0}>
          <div class="state-desc" style="color:#fbbf24;margin-bottom:6px;">
            {saSkipped() === 1 ? t("saSkippedOne") : t("saSkippedMany", { count: saSkipped() })}
          </div>
        </Show>
        <Show when={backendMode() === "standalone" && saActiveRepo()}>
          <div class="sa-vault-chip" title={saActiveRepo()}>
            {saActiveRepo()}
          </div>
        </Show>
        <input
          class="search-input"
          type="search"
          autocomplete="off"
          placeholder={t("searchPlaceholder")}
          value={searchQuery()}
          onInput={onSearchInput}
        />
        <Show when={backendMode() !== "standalone" && vaultChips().some((c) => !c.unlocked)}>
          <div class="vault-chips">
            <For each={vaultChips().filter((c) => !c.unlocked)}>
              {(c) => (
                <div
                  class={`vault-chip ${c.removed ? "danger" : "clickable"}`}
                  role={c.removed ? undefined : "button"}
                  title={c.removed ? undefined : t("askUnlock")}
                  onClick={c.removed ? undefined : () => askUnlock(c)}
                >
                  {c.removed
                    ? t("spaceRemoved")
                    : `${c.display_name} ${t("lockedChip")}${
                        unlockRequested().has(c.slug) ? ` ${t("unlockRequested")}` : ""
                      }`}
                </div>
              )}
            </For>
          </div>
        </Show>
        <Show when={!searchActive() && matches().length === 0}>
          <div class="state-block">
            <div class="state-desc">{t("noMatches")}</div>
          </div>
          <Show when={activeVault()}>
            <button class="btn-primary" onClick={() => addEntryInApp()}>{t("addEntry")}</button>
          </Show>
        </Show>
        <Show when={searchActive() && searchResults() !== null && searchResults().length === 0}>
          <div class="state-block">
            <div class="state-desc">{t("searchNoResults")}</div>
          </div>
        </Show>
        {/* An empty list must not render: a zero-height flex child still
            consumes its gap slot and doubles the space to the Refresh button. */}
        <Show when={(searchActive() ? searchResults() || [] : matches()).length > 0}>
          <div class="matches-list">
            <For each={searchActive() ? searchResults() || [] : matches()}>
            {(m) => {
              const isLogin = () => !m.cipher_type || m.cipher_type === "login";
              const isCard = () => m.cipher_type === "card";
              const expanded = () => expandedCards()[cardKey(m)];
              return (
              <div class="match-card">
                <div class="match-header">
                  <div class="match-info">
                    <div class="match-name">{m.name}</div>
                    <Show when={m.username}>
                      <div class="match-user">{m.username}</div>
                    </Show>
                    <Show when={multiVault() && m.vault_name}>
                      <div class="match-vault">{m.vault_name}</div>
                    </Show>
                  </div>
                  <button
                    type="button"
                    class={["btn-icon btn-icon--expand", { expanded: Boolean(expanded()) }]}
                    aria-expanded={Boolean(expanded())}
                    onClick={() => toggleExpand(m)}
                    title={expanded() ? t("collapseDetails") : t("expandDetails")}
                  >
                    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                      <polyline points="6 9 12 15 18 9" />
                    </svg>
                  </button>
                </div>
                <div class="match-actions-row">
                  <div class="match-secondary-actions">
                    <Show when={m.username}>
                      <button class="btn-icon" onClick={() => copyField(m, "username")} title={t("copyUsername")}>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                          <path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2" />
                          <circle cx="12" cy="7" r="4" />
                        </svg>
                      </button>
                    </Show>
                    <Show when={isLogin()}>
                      <button class="btn-icon" onClick={() => copyField(m, "password")} title={t("copyPassword")}>
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" stroke="none">
                          <path d="M2,17h20v2H2V17z M3.15,12.95L4,11.47l0.85,1.48l1.3-0.75L5.3,10.72H7v-1.5H5.3l0.85-1.47L4.85,7L4,8.47L3.15,7l-1.3,0.75L2.7,9.22H1v1.5h1.7L1.85,12.2L3.15,12.95z M9.85,12.2l1.3,0.75L12,11.47l0.85,1.48l1.3-0.75l-0.85-1.48H15v-1.5h-1.7l0.85-1.47L12.85,7L12,8.47L11.15,7l-1.3,0.75l0.85,1.47H9v1.5h1.7L9.85,12.2z M23,9.22h-1.7l0.85-1.47L20.85,7L20,8.47L19.15,7l-1.3,0.75l0.85,1.47H17v1.5h1.7l-0.85,1.48l1.3,0.75L20,11.47l0.85,1.48l1.3-0.75l-0.85-1.48H23V9.22z" />
                        </svg>
                      </button>
                      {/* A row without the flag comes from a daemon older than 0.1.7. */}
                      <button
                        class={["btn-icon", { "totp-ring": Boolean(m.totp && m.totp_period) }]}
                        style={{ "--totp-sweep": totpSweepDeg(m) }}
                        onClick={() => copyTotp(m)}
                        disabled={m.totp === false}
                        title={t("copyTotp")}
                      >
                        <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                          <circle cx="12" cy="12" r="10" />
                          <polyline points="12 6 12 12 16 14" />
                        </svg>
                      </button>
                    </Show>
                    <button class="btn-icon btn-icon--view" onClick={() => viewInApp(m)} title={t("viewInApp")}>
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                        <circle cx="12" cy="12" r="3" />
                      </svg>
                    </button>
                  </div>
                  <Show when={isLogin() || isCard()}>
                    <button class="btn-primary-mini" onClick={() => fill(m)}>
                      <svg version="1.1" xmlns="http://www.w3.org/2000/svg" style="display: block; margin-right: 4px;" viewBox="398 241 1210 1186" width="12" height="12" fill="currentColor" aria-hidden="true">
                        <path fill-rule="evenodd" d="M 1122.13 596.276 C 1165.63 593.389 1180.97 627.138 1210.25 652.948 C 1218.84 660.529 1225.32 672.212 1227.69 683.437 C 1234.94 717.702 1215.22 733.967 1193.57 755.648 L 1153.64 795.602 L 1001.65 947.544 L 693.63 1255.53 L 593.963 1355.23 C 576.65 1372.55 559.163 1390.32 541.54 1407.32 C 533.773 1414.81 523.021 1418.82 512.584 1421.01 C 499.334 1421.92 480.812 1420.85 470.686 1411.27 C 449.043 1390.77 409.712 1361.26 403.906 1331.16 C 397.263 1296.71 424.914 1276.08 446.213 1254.75 L 496.249 1204.71 L 672.873 1028.09 L 953.028 747.921 L 1044.14 656.732 C 1059.82 641.056 1075.75 624.734 1091.82 609.474 C 1099.99 601.726 1111.19 598.066 1122.13 596.276 z M 1127.27 639.072 C 1130.08 639.359 1133.73 639.84 1136.09 641.516 C 1147.37 649.832 1155.79 661.024 1166.09 670.677 C 1173.19 677.334 1186.13 687.382 1185.86 697.879 C 1185.8 700.277 1179.44 708.003 1177.59 709.874 C 1135.59 752.344 1093.09 794.372 1050.88 836.621 C 1049.09 838.417 1049.71 837.984 1047.35 837.845 L 985.97 776.392 L 1077.24 685.135 C 1086.67 675.699 1117.43 642.611 1127.27 639.072 z" />
                        <path d="M 1396.34 246.061 C 1415.58 246.131 1417.04 267.793 1423.37 283.05 C 1433.88 308.337 1449 331.449 1467.97 351.207 C 1484.69 368.486 1504.13 382.909 1525.52 393.902 C 1535.33 398.917 1545.99 403.599 1556.82 406.98 C 1567.33 410.259 1583.55 416.818 1577.67 431.392 C 1573.25 442.334 1548.59 447.505 1537.14 452.668 C 1489.67 473.505 1451.21 510.625 1428.71 557.328 C 1423.12 568.834 1419.72 578.606 1415.42 590.607 C 1411.95 600.283 1410.44 602.096 1401.67 606.028 C 1383.08 606.308 1381.62 588.551 1376.13 574.016 C 1356.57 523.317 1318.83 481.721 1270.27 457.338 C 1256.26 450.31 1243.65 446.262 1229.2 440.652 C 1224.83 438.87 1220.84 435.445 1219.51 430.754 C 1213.7 410.268 1246.45 405.824 1261.4 399.009 C 1272.22 394.141 1282.64 388.429 1292.56 381.926 C 1327.75 358.649 1355.49 325.73 1372.47 287.106 C 1377.15 276.688 1379.78 265.978 1384.54 255.72 C 1387.43 249.495 1390.14 248.121 1396.34 246.061 z" />
                        <path d="M 1337.16 766.908 C 1351.53 767.512 1351.28 780.746 1356.01 792.027 C 1362.89 808.446 1370.98 820.144 1382.33 833.568 C 1402.14 856.993 1427.55 867.761 1455.04 878.907 C 1458.61 880.359 1460.32 886.912 1458.83 890.343 C 1455.95 897.015 1442.66 900.7 1436.09 903.349 C 1403.1 916.286 1376.12 941.046 1360.4 972.801 C 1353.71 986.005 1352.51 1001.22 1342.05 1007.1 C 1327.26 1006.14 1328.21 993.532 1323.02 981.558 C 1307.57 945.944 1278.88 916.167 1241.95 902.994 C 1235.95 900.855 1225.79 897.004 1221.34 892.277 C 1218.39 887.574 1220.12 880.606 1225.55 878.335 C 1248.52 868.717 1267.98 861.436 1286.92 843.905 C 1296.9 834.558 1305.58 823.907 1312.71 812.241 C 1321.39 797.951 1325.03 785.518 1332.22 770.727 C 1332.71 769.731 1336.01 767.613 1337.16 766.908 z" />
                        <path d="M 1521.99 624.782 C 1530.47 625.43 1532.59 633.197 1535.51 640.719 C 1544.59 664.175 1562 681.179 1584.91 691.266 C 1590.95 693.927 1599.44 695.162 1602.53 700.814 C 1600.99 709.141 1583.39 713.098 1575.66 717.526 C 1558.01 727.634 1546 740.866 1537.31 759.266 C 1534.2 765.849 1531.8 772.851 1528.22 779.067 L 1522.97 778.678 C 1516.44 774.937 1510.35 752.637 1503.81 744.321 C 1494.74 732.791 1491.08 729.246 1479.01 720.892 C 1469.47 714.297 1451.97 711.31 1447.99 702.843 C 1448.21 701.136 1448.54 697.681 1450.46 696.979 C 1478.98 686.558 1503.73 669.648 1514.23 639.736 C 1515.7 635.557 1518.83 628.333 1521.99 624.782 z" />
                      </svg>
                      {t("fill")}
                    </button>
                  </Show>
                </div>
                <Show when={expanded()}>
                  <div class="match-details">
                    <Show when={expanded()?.status === "loading"}>
                      <div class="match-details-status">
                        <BaluardSpinner size={14} />
                        <span>{t("detailsLoading")}</span>
                      </div>
                    </Show>
                    <Show when={expanded()?.status === "error"}>
                      <div class="match-details-status match-details-error">{t("detailsError")}</div>
                    </Show>
                    <Show when={expanded()?.status === "ready"}>
                      {(() => {
                        const d = expanded().details;
                        const hasAny = d.fields.length > 0 || d.customFields.length > 0 || Boolean(d.notes);
                        return (
                          <Show
                            when={hasAny}
                            fallback={<div class="match-details-status">{t("detailsEmpty")}</div>}
                          >
                            <Show when={d.fields.length > 0}>
                              <div class="match-details-section">
                                <div class="match-details-heading">{t("detailsFieldsSection")}</div>
                                <For each={d.fields}>
                                  {(f) => {
                                    const revealed = () => Boolean(revealedValues()[`${cardKey(m)}:${f.key}`]);
                                    return (
                                      <div class="match-detail-row">
                                        <div class="match-detail-meta">
                                          <div class="match-detail-label">{f.label}</div>
                                          <div class="match-detail-value">
                                            {f.sensitive && !revealed() ? "••••••••" : f.value}
                                          </div>
                                        </div>
                                        <div class="match-detail-actions">
                                          <Show when={f.sensitive}>
                                            <button
                                              type="button"
                                              class="btn-icon btn-icon--xs"
                                              onClick={() => toggleReveal(m, f.key)}
                                              title={revealed() ? t("hideValue") : t("revealValue")}
                                            >
                                              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                                                <circle cx="12" cy="12" r="3" />
                                              </svg>
                                            </button>
                                          </Show>
                                          <button
                                            type="button"
                                            class="btn-icon btn-icon--xs"
                                            onClick={() => copyDetailValue(m, f.key, f.value)}
                                            title={t("copyValue", { label: f.label })}
                                          >
                                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                              <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                                            </svg>
                                          </button>
                                        </div>
                                      </div>
                                    );
                                  }}
                                </For>
                              </div>
                            </Show>
                            <Show when={d.customFields.length > 0}>
                              <div class="match-details-section">
                                <div class="match-details-heading">{t("detailsCustomFieldsSection")}</div>
                                <For each={d.customFields}>
                                  {(cf) => {
                                    const revealed = () => Boolean(revealedValues()[`${cardKey(m)}:${cf.key}`]);
                                    return (
                                      <div class="match-detail-row">
                                        <div class="match-detail-meta">
                                          <div class="match-detail-label">{cf.label}</div>
                                          <div class="match-detail-value">
                                            {cf.sensitive && !revealed() ? "••••••••" : cf.value}
                                          </div>
                                        </div>
                                        <div class="match-detail-actions">
                                          <Show when={cf.sensitive}>
                                            <button
                                              type="button"
                                              class="btn-icon btn-icon--xs"
                                              onClick={() => toggleReveal(m, cf.key)}
                                              title={revealed() ? t("hideValue") : t("revealValue")}
                                            >
                                              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                                <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
                                                <circle cx="12" cy="12" r="3" />
                                              </svg>
                                            </button>
                                          </Show>
                                          <button
                                            type="button"
                                            class="btn-icon btn-icon--xs"
                                            onClick={() => copyDetailValue(m, cf.key, cf.value)}
                                            title={t("copyValue", { label: cf.label })}
                                          >
                                            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                              <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                                            </svg>
                                          </button>
                                        </div>
                                      </div>
                                    );
                                  }}
                                </For>
                              </div>
                            </Show>
                            <Show when={d.notes}>
                              <div class="match-details-section">
                                <div class="match-details-notes-header">
                                  <div class="match-details-heading">{t("detailsNotesSection")}</div>
                                  <button
                                    type="button"
                                    class="btn-icon btn-icon--xs"
                                    onClick={() => copyDetailValue(m, "notes", d.notes)}
                                    title={t("copyNotes")}
                                  >
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
                                      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
                                    </svg>
                                  </button>
                                </div>
                                <pre class="match-notes-body">{d.notes}</pre>
                              </div>
                            </Show>
                          </Show>
                        );
                      })()}
                    </Show>
                  </div>
                </Show>
                <Show when={copied().startsWith(`username-${m.id}`) || copied().startsWith(`password-${m.id}`) || copied().startsWith(`totp-${m.id}`) || copied().startsWith(`detail-${m.id}-`)}>
                  <div class="toast-copied">
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" style="display:inline-block;vertical-align:middle;">
                      <polyline points="20 6 9 17 4 12" />
                    </svg>
                    <span>{t("copied")}</span>
                  </div>
                </Show>
              </div>
              );
            }}
            </For>
          </div>
        </Show>
        <Show when={!searchActive()}>
          <button class="btn-secondary" onClick={() => refresh(false)}>{t("refresh")}</button>
        </Show>
      </Show>

      <Show when={state() === "error"}>
        {(() => {
          // Keep the raw technical error out of the UI (users see a friendly
          // message) but surface it for debugging so a stale-token / NMH
          // glitch is diagnosable from the console.
          if (error()) console.error("[baluard] popup error:", error());
          return null;
        })()}
        <StateBlock
          title={t("errorTitle")}
          desc={t("errorTimeout")}
          class="danger"
        />
        <button onClick={() => refresh(false)} class="btn-secondary">{t("retry")}</button>
      </Show>
      </Show>
    </div>
  );
}

function StateBlock(props) {
  return (
    <div class={`state-block ${props.class || ""}`}>
      <div class="state-title">{props.title}</div>
      <div class="state-desc">{props.desc}</div>
    </div>
  );
}

// ── Passkey popout (WebAuthn ceremony UI) ──
// The service worker opens this page as a small popup window
// (popup.html#/passkey/<sessionId>) whenever a ceremony needs a decision:
// registration save-target, assertion pick, not-found/excluded notices, or
// the unlock-and-retry prompt. All decisions ride runtime messaging back to
// the SW (passkey.ui.*); the SW closes the window after acting.
function BaluardLogo(props) {
  const id = props.id || "pop";
  return (
    <svg width="18" height="18" viewBox="0 0 512 512" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <defs>
        <linearGradient id={`${id}-shackle`} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stop-color="#ded8fc" />
          <stop offset="100%" stop-color="#cfc6f9" />
        </linearGradient>
        <linearGradient id={`${id}-body`} x1="20%" y1="0%" x2="80%" y2="100%">
          <stop offset="0%" stop-color="#c5f279" />
          <stop offset="50%" stop-color="#b3e55c" />
          <stop offset="100%" stop-color="#9dce47" />
        </linearGradient>
      </defs>
      <path d="M 172 205 V 150 C 172 103 209 66 256 66 C 303 66 340 103 340 150 V 205 H 294 V 150 C 294 128 277 111 256 111 C 235 111 218 128 218 150 V 205 Z" fill={`url(#${id}-shackle)`} />
      <path d="M 136 205 H 184 V 228 H 228 V 205 H 284 V 228 H 328 V 205 H 376 C 384 205 388 209 388 217 V 405 C 388 424 374 438 355 438 H 157 C 138 438 124 424 124 405 V 217 C 124 209 128 205 136 205 Z" fill={`url(#${id}-body)`} />
      <path d="M317.8351477449456 361.56298600311044Q317.8351477449456 347.19284603421465 304.98911353032656 337.6127527216174L281.6920684292379 320.4121306376361L295.6267496111975 309.5256609642302Q303.02954898911355 303.646967340591 303.02954898911355 294.50233281493Q303.02954898911355 280.56765163297047 288.8771384136858 272.07620528771383Q276.68429237947123 264.89113530326597 262.0964230171073 264.89113530326597Q248.59720062208396 264.89113530326597 226.82426127527214 273.38258164852255Q211.800933125972 279.04354587869364 203.09175738724727 282.3094867807154Q194.38258164852255 285.5754276827372 191.98755832037324 286.01088646967344V291.0186625194401Q205.05132192846034 296.8973561430793 205.05132192846034 315.6220839813375V377.45723172628306Q205.05132192846034 383.9891135303266 199.17262830482113 394.0046656298601L193.51166407465007 403.8024883359254V408.37480559875587Q202.00311041990668 404.67340590979785 204.18040435458786 404.0202177293935Q208.09953343701397 402.27838258164854 216.3732503888025 402.27838258164854Q223.12286158631414 402.27838258164854 237.71073094867805 405.3265940902022Q252.29860031104198 408.37480559875587 259.04821150855366 408.37480559875587Q276.248833592535 408.37480559875587 296.27993779160187 393.78693623639197Q317.8351477449456 377.8926905132193 317.8351477449456 361.56298600311044ZM278.6438569206843 294.50233281493Q278.6438569206843 302.99377916018665 269.71695178849143 311.9206842923795Q264.7091757387247 316.9284603421462 250.3390357698289 325.2021772939347Q244.67807153965785 328.4681181959565 240.3234836702955 331.40746500777607Q235.96889580093313 334.3468118195957 232.92068429237946 336.74183514774495Q232.48522550544322 336.3063763608087 231.61430793157075 336.3063763608087Q231.61430793157075 336.3063763608087 229.43701399688956 336.74183514774495L229.00155520995332 319.5412130637636L228.7838258164852 302.1228615863142Q228.34836702954897 290.58320373250393 238.14618973561429 282.3094867807154Q247.50855365474337 274.68895800933126 259.04821150855366 274.68895800933126Q262.9673405909798 274.68895800933126 266.55987558320373 276.3219284603422Q270.15241057542767 277.95489891135304 272.7651632970451 280.67651632970455Q275.3779160186625 283.398133748056 277.01088646967344 286.99066874027994Q278.6438569206843 290.58320373250393 278.6438569206843 294.50233281493ZM288.4416796267496 372.8849144634526Q288.4416796267496 382.4650077760498 279.29704510108866 389.8678071539658Q269.93468118195955 397.48833592534993 260.57231726283044 397.48833592534993Q244.2426127527216 397.48833592534993 236.18662519440124 383.5536547433904Q229.43701399688956 372.23172628304826 229.43701399688956 354.81337480559876Q229.43701399688956 351.76516329704515 240.5412130637636 344.144634525661Q251.86314152410574 336.74183514774495 255.78227060653188 336.74183514774495Q262.7496111975116 336.74183514774495 275.59564541213064 351.1119751166408Q288.4416796267496 365.6998444790047 288.4416796267496 372.8849144634526Z" fill="#091315" />
    </svg>
  );
}

function PasskeyPopout(props) {
  const [view, setView] = createSignal(null); // uiState payload or {gone}
  const [busy, setBusy] = createSignal(false);
  const [uvPw, setUvPw] = createSignal("");

  async function pull() {
    const r = await chrome.runtime
      .sendMessage({ action: "passkey.ui.state", sessionId: props.sessionId })
      .catch(() => null);
    if (!r || !r.ok) {
      setView({ gone: true });
      return;
    }
    setView(r.payload);
    if (r.payload.gone) setTimeout(() => window.close(), 400);
  }

  // Synchronous dedupe gate: Solid 2 batches signal writes per task, so a
  // second keydown handler in the same dispatch batch still reads busy()
  // as false even after setBusy(true).
  let deciding = false;
  async function decide(decision) {
    // One decision per ceremony: a rapid double Enter/click must not push
    // the assertion twice to the service worker.
    if (busy() || deciding) return;
    deciding = true;
    setBusy(true);
    const r = await chrome.runtime
      .sendMessage({ action: "passkey.ui.decide", sessionId: props.sessionId, decision })
      .catch(() => null);
    deciding = false;
    setBusy(false);
    if (!r || !r.ok) {
      setView({ gone: true });
      setTimeout(() => window.close(), 400);
      return;
    }
    // Decisions either finish the ceremony (window closes server-side) or
    // return fresh state (retry loops).
    await pull();
  }

  onSettled(() => {
    document.body.classList.add("is-popout");
    void pull();
  });
  onCleanup(() => {
    document.body.classList.remove("is-popout");
  });

  const v = () => view() || {};
  const show = (kind) => v().kind === kind;

  const PasskeyKeyIcon = (iconProps) => (
    <svg width={iconProps.size || 16} height={iconProps.size || 16} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
    </svg>
  );

  const GlobeIcon = () => (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="10" />
      <line x1="2" y1="12" x2="22" y2="12" />
      <path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z" />
    </svg>
  );

  const ChevronIcon = () => (
    <svg class="pk-option-arrow" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polyline points="9 18 15 12 9 6" />
    </svg>
  );

  return (
    <div class="baluard-popup is-popout">
      <style>{popupCss}</style>
      <div class="popup-header">
        <div style="display: flex; align-items: center; gap: 8px;">
          <BaluardLogo id="pk" />
          <strong class="brand-title">{t("title")}</strong>
        </div>
        <span class="pk-badge">
          <PasskeyKeyIcon size={11} />
          {t("passkeyBadge")}
        </span>
      </div>
      <Show when={!v().gone} fallback={
        <div class="pk-status-card">
          <div class="pk-status-icon">
            <PasskeyKeyIcon size={16} />
          </div>
          <div class="pk-status-body">
            <div class="state-desc">{t("passkeyDone")}</div>
          </div>
        </div>
      }>
        <Show when={show("confirmRegister")}>
          <div class="pk-hero">
            <div class="pk-title">{t("passkeySaveTitle")}</div>
            <div class="pk-desc">{t("passkeySaveDesc")}</div>
            {/* The rpId is the daemon-validated site identity; the page-supplied rp.name is never displayed. */}
            <div class="pk-site-row">
              <span class="pk-site-pill">
                <GlobeIcon />
                {v().rpId}
              </span>
              <Show when={v().userName}>
                <span class="pk-user-pill">{v().userName}</span>
              </Show>
            </div>
          </div>
          <Show when={(v().siteRows || []).length > 0}>
            <div class="pk-section-label">{t("passkeySaveInto")}</div>
            <div class="matches-list">
              <For each={v().siteRows}>
                {(row) => (
                  <div
                    class="match-card pk-option"
                    role="button"
                    tabIndex={0}
                    aria-disabled={busy()}
                    onClick={() => !busy() && decide({ kind: "confirmRegister", cipher_id: row.cipher_id, vault_slug: row.vault_slug })}
                    onKeyDown={(e) => e.key === "Enter" && decide({ kind: "confirmRegister", cipher_id: row.cipher_id, vault_slug: row.vault_slug })}
                  >
                    <div class="pk-option-icon">
                      <PasskeyKeyIcon size={17} />
                    </div>
                    <div class="match-info">
                      <div class="match-name">{row.name}</div>
                      <Show when={row.username}>
                        <div class="match-user">{row.username}</div>
                      </Show>
                    </div>
                    <ChevronIcon />
                  </div>
                )}
              </For>
            </div>
          </Show>
          <div class="pk-footer">
            <button
              class="btn-primary"
              disabled={busy()}
              onClick={() => decide({ kind: "confirmRegister", new_login: { name: v().rpName, username: v().userName || undefined } })}
            >
              {t("passkeyNewEntry")}
            </button>
          </div>
        </Show>
        <Show when={show("pickAssertion")}>
          <div class="pk-hero">
            <div class="pk-title">{t("passkeyPickTitle")}</div>
            <div class="pk-desc">{t("passkeyPickDesc")}</div>
            <div class="pk-site-row">
              <span class="pk-site-pill">
                <GlobeIcon />
                {v().rpId}
              </span>
            </div>
          </div>
          <div class="matches-list">
            <For each={v().rows || []}>
              {(row) => (
                <div
                  class="match-card pk-option"
                  role="button"
                  tabIndex={0}
                  aria-disabled={busy()}
                  onClick={() => !busy() && decide({ kind: "pickAssertion", credential_id: row.credential_id })}
                  onKeyDown={(e) => e.key === "Enter" && decide({ kind: "pickAssertion", credential_id: row.credential_id })}
                >
                  <div class="pk-option-icon">
                    <PasskeyKeyIcon size={17} />
                  </div>
                  <div class="match-info">
                    <div class="match-name">{row.name}</div>
                    <Show when={row.username}>
                      <div class="match-user">{row.username}</div>
                    </Show>
                  </div>
                  <ChevronIcon />
                </div>
              )}
            </For>
          </div>
          <div class="pk-footer">
            <button class="btn-ghost" disabled={busy()} onClick={() => decide({ kind: "cancel" })}>
              {t("passkeyCancel")}
            </button>
          </div>
        </Show>
        <Show when={show("notFound")}>
          <div class="pk-status-card">
            <div class="pk-status-icon">
              <PasskeyKeyIcon size={17} />
            </div>
            <div class="pk-status-body">
              <div class="state-title">{t("passkeyNotFoundTitle")}</div>
              <div class="state-desc">{t("passkeyNotFoundDesc")}</div>
            </div>
          </div>
          <div class="pk-footer">
            <button class="btn-secondary" onClick={() => decide({ kind: "dismiss" })}>
              {t("passkeyCancel")}
            </button>
          </div>
        </Show>
        <Show when={show("excluded")}>
          <div class="pk-status-card">
            <div class="pk-status-icon">
              <PasskeyKeyIcon size={17} />
            </div>
            <div class="pk-status-body">
              <div class="state-title">{t("passkeyExcludedTitle")}</div>
              <div class="state-desc">{t("passkeyExcludedDesc")}</div>
            </div>
          </div>
          <div class="pk-footer">
            <button class="btn-secondary" onClick={() => decide({ kind: "dismiss" })}>
              {t("passkeyCancel")}
            </button>
          </div>
        </Show>
        <Show when={show("locked")}>
          <div class="pk-status-card danger">
            <div class="pk-status-icon">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
                <path d="M7 11V7a5 5 0 0 1 10 0v4" />
              </svg>
            </div>
            <div class="pk-status-body">
              <div class="state-title">{t("passkeyLockedTitle")}</div>
              <div class="state-desc">{t("passkeyLockedDesc")}</div>
            </div>
          </div>
          <div class="pk-footer">
            <button class="btn-primary" disabled={busy()} onClick={() => decide({ kind: "retryUnlock" })}>
              {t("passkeyRetry")}
            </button>
            <button class="btn-ghost" disabled={busy()} onClick={() => decide({ kind: "cancel" })}>
              {t("passkeyCancel")}
            </button>
          </div>
        </Show>
        <Show when={show("uv")}>
          <div class="pk-hero">
            <div class="pk-title">{t("passkeyUvTitle")}</div>
            <div class="pk-desc">{t("passkeyUvDesc")}</div>
            <div class="pk-site-row">
              <span class="pk-site-pill">
                <GlobeIcon />
                {v().rpId}
              </span>
            </div>
          </div>
          <input
            type="password"
            class="pk-uv-input"
            autoComplete="off"
            spellcheck={false}
            placeholder={t("passkeyUvPlaceholder")}
            disabled={busy()}
            value={uvPw()}
            onInput={(e) => setUvPw(e.currentTarget.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && !busy() && uvPw()) {
                const pw = uvPw();
                setUvPw("");
                decide({ kind: "uvSubmit", master_password: pw });
              }
            }}
          />
          <Show when={v().uvError}>
            <div class="pk-uv-error" role="alert">{v().uvError}</div>
          </Show>
          <div class="pk-footer">
            <button
              class="btn-primary"
              disabled={busy() || !uvPw()}
              onClick={() => {
                const pw = uvPw();
                setUvPw("");
                decide({ kind: "uvSubmit", master_password: pw });
              }}
            >
              {t("passkeyUvVerify")}
            </button>
            <button class="btn-ghost" disabled={busy()} onClick={() => decide({ kind: "dismiss" })}>
              {t("passkeyCancel")}
            </button>
          </div>
        </Show>
      </Show>
    </div>
  );
}

// Route: the popup doubles as the passkey ceremony popout via the hash
// (popup.html#/passkey/<sessionId>) that the service worker appends when it
// opens the window.
const passkeySession = (location.hash || "").match(/^#\/passkey\/(.+)$/);
render(
  () =>
    passkeySession ? (
      <PasskeyPopout sessionId={decodeURIComponent(passkeySession[1])} />
    ) : (
      <App />
    ),
  document.body
);

