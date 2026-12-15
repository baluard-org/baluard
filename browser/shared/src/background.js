// Background service worker (MV3).
//
// Owns the single long-lived native-messaging port to `baluard-nmh`,
// multiplexes {id}-tagged requests, runs the version handshake on connect,
// and routes popup/content-script messages.
//
// Per Decision 2: holds NO secrets in chrome.storage beyond transient request
// IDs. The bridge token lives in the NMH's memory, never here.

import { DEFAULT_SETTINGS, getSettings, normalizeClearSeconds } from "./settings.js";
import { originOf } from "./url.js";
import { createPasskeyClient } from "./passkey-client.js";
import { createStandaloneManager } from "./standalone.js";

const NMH_HOST = "app.baluard.browser"; // packages ship the legacy xyz.actitud.baluard alias too, so 0.1.0 store installs keep pairing
const MIN_NMH_VERSION = "0.1.0";

let port = null;
let pending = new Map(); // id -> {resolve, reject}
let nextId = 1;
// B7: fail closed until the connect-time ping handshake proves the NMH is
// current. Cleared ONLY in the ping-success branch; a missing, slow, or
// stale host leaves it true and every non-ping send refuses.
let versionSkew = false;
// NMH/app + protocol versions from the connect-time ping payload. Kept at
// module scope so the popup's diagnostics route can surface them without a
// round trip through the NMH (which may be mid-reconnect).
let nmhVersion = "0.0.0";
let protoVersion = null;
// Settles once per connection when the handshake ping resolves, fails, or
// times out. Non-ping sends queue on it (see send()).
let handshake = null;
const HANDSHAKE_TIMEOUT_MS = 5000;

// Last native-messaging disconnect reason (from chrome.runtime.lastError).
// Surfaced to the popup so the user isn't staring at a generic failure.
// Chromium sets lastError on disconnect with the real cause, e.g.
// "Specified native messaging host not found" or
// "Access to the specified native messaging host is forbidden".

function connect() {
  try {
    port = chrome.runtime.connectNative(NMH_HOST);
  } catch (e) {
    port = null;
    return;
  }
  port.onMessage.addListener(onMessage);
  port.onDisconnect.addListener(() => {
    // Chrome populates lastError with the *reason* the host failed to start.
    const reason = chrome.runtime.lastError?.message || "disconnected";
    console.error("[baluard] NMH disconnected:", reason);
    port = null;
    // Reject all in-flight; the popup will see failures + reconnect on next action.
    for (const { reject } of pending.values()) {
      try {
        const e = new Error(reason);
        e.code = classifyDisconnect(reason);
        reject(e);
      } catch (_) {}
    }
    pending.clear();
  });
  // Version handshake immediately on connect. Hard-fail closed on
  // skew: a password manager must never silently run a
  // partially-understood protocol.
  // B7: the handshake promise gates every non-ping send. Until it settles,
  // actions queue instead of racing an unverified host; if the ping fails
  // or times out, queued actions reject with the cannot-reach error.
  handshake = withTimeout(
    send("ping", {}).then((r) => {
      // ping's payload is a JSON string like {"nmh_version":"0.1.0",...}.
      let nmh = "0.0.0";
      try {
        const raw = typeof r === "string" ? r : (r && r.payload);
        const parsed = JSON.parse(raw);
        nmh = parsed.nmh_version || "0.0.0";
      protoVersion = typeof parsed.proto_version === "number" ? parsed.proto_version : null;
      nmhVersion = nmh;
      } catch (_) {}
      if (compareVersions(nmh, MIN_NMH_VERSION) < 0) {
        versionSkew = true;
        // Keep the stale port open and every send rejects with version-skew
        // even after the user updates the desktop app.
        try { port?.disconnect(); } catch {}
        port = null;
        console.error(
          `[baluard] NMH version ${nmh} < required ${MIN_NMH_VERSION}. Extension disabled until the Baluard desktop app is updated.`
        );
      } else {
        versionSkew = false;
      }
    }),
    HANDSHAKE_TIMEOUT_MS
  );
  // A failed handshake (ping error or timeout) leaves every later send
  // queued on a permanently-rejected promise while the port stays open -
  // the SW would never recover until restart. Drop the port so the next
  // send reconnects and re-handshakes against a fresh host. Attaching the
  // handler does not consume the rejection: queued sends still see it.
  handshake.catch(() => {
    try {
      port?.disconnect();
    } catch {}
    port = null;
  });
}

function onMessage(msg) {
  if (!msg || msg.id == null) return;
  const entry = pending.get(msg.id);
  if (!entry) {
    return;
  }
  pending.delete(msg.id);
  if (msg.ok) entry.resolve(msg);
  else entry.reject(buildError(msg));
}

function buildError(msg) {
  const e = new Error(msg.error || "unknown");
  e.code = msg.code || "proto";
  return e;
}

// Exported for unit tests; not used outside the SW module otherwise.
export { buildError, send };

// One TOTP window per row: presence flag plus an integer period in [1,3600],
// 0 when unusable. Exported for the clamp unit test.
function clampTotpPeriod(v) {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 3600 ? n : 0;
}

const standalone = createStandaloneManager();

async function getBackendMode() {
  const s = await getSettings();
  return s?.backendMode === "standalone" ? "standalone" : "native";
}

function parsePayloadObj(payload) {
  if (!payload) return {};
  if (typeof payload === "string") {
    try {
      return JSON.parse(payload);
    } catch {
      return {};
    }
  }
  return payload;
}

function setOffscreenKeepalive(active) {
  if (!chrome.offscreen || !chrome.offscreen.createDocument) return;
  if (active) {
    ensureOffscreen()
      .then(() =>
        chrome.runtime.sendMessage({ target: "offscreen", action: "offscreen-keepalive-start" })
      )
      .catch(() => {});
  } else {
    hasOffscreenDocument()
      .then((exists) => {
        if (exists) {
          return chrome.runtime.sendMessage({ target: "offscreen", action: "offscreen-keepalive-stop" });
        }
      })
      .catch(() => {});
  }
}

function send(action, payload) {
  return (async () => {
    if ((await getBackendMode()) === "standalone") {
      const res = await standalone.handleAction(action, parsePayloadObj(payload));
      if (action === "standalone.request_access") {
        setOffscreenKeepalive(true);
      } else if (action === "standalone.cancel_access") {
        setOffscreenKeepalive(false);
      } else if (action === "standalone.poll_access" || action === "standalone.access_status") {
        try {
          const parsed = JSON.parse(res?.payload || "{}");
          if (parsed.status !== "pending") setOffscreenKeepalive(false);
        } catch {}
      }
      return res;
    }
    return new Promise((resolve, reject) => {
      if (!port) {
        // A version-skewed port is dropped on purpose; only a ping (the
        // popup's retry) may reconnect and re-handshake against a new binary.
        if (versionSkew && action !== "ping") {
          reject(
            err("Baluard desktop app is out of date. Update it to use the extension.", "version-skew")
          );
          return;
        }
        // Try (re)connect once.
        connect();
      }
      if (!port) {
        reject(err("Cannot reach the Baluard app. Is it running?", "no-daemon"));
        return;
      }
      // B7: single choke point for the version gate — covers direct send()
      // callers (badge, inline handlers), not just the onMessage route.
      const dispatch = () => {
        if (action !== "ping" && versionSkew) {
          reject(
            err("Baluard desktop app is out of date. Update it to use the extension.", "version-skew")
          );
          return;
        }
        const id = nextId++;
        pending.set(String(id), { resolve, reject });
        port.postMessage({
          id: String(id),
          action,
          payload: typeof payload === "string" ? payload : JSON.stringify(payload),
        });
      };
      // B7: queue non-ping traffic until the handshake settles.
      if (action !== "ping" && handshake) {
        handshake.then(dispatch, reject);
      } else {
        dispatch();
      }
    });
  })();
}

// Map a Chromium native-messaging disconnect reason to a friendly code.
// "not found" / "forbidden" => no-daemon (manifest missing or NMH not installed).
// Anything else stays generic but the raw reason travels in the message.
export function classifyDisconnect(reason) {
  const r = (reason || "").toLowerCase();
  if (r.includes("not found") || r.includes("forbidden")) return "no-daemon";
  return "nmh-error";
}

function err(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

// B7: reject with the cannot-reach error after `ms` unless `promise`
// settles first. Covers the handshake ping stalling forever against a
// half-started or hung NMH.
function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(
      () => reject(err("Cannot reach the Baluard app. Is it running?", "no-daemon")),
      ms
    );
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// ── Inline autofill: sender-gated routes ──
// The inline content script runs IN the page's principal. Everything it asks
// for must be gated on the SENDER (privileged tab metadata Chrome attaches),
// never on anything the message payload claims. A hostile page cannot forge
// these messages (no externally_connectable), but our own injected script is
// reachable from page-influenced events — so the rules are:
//   inline.matches -> match against sender.tab.url ONLY.
//   inline.fill    -> fetch the credential, then PUSH it to the requesting
//                     tab as baluard-inline-fill with expectedOrigin derived
//                     from sender.tab.url. It is NEVER returned as the
//                     message response (a page-compromised handler must not
//                     be able to read the credential out of a response).

// Extract the trustworthy URL for a content-script sender. Returns "" when
// the sender is not a tab or the URL is not a normal web page (fail closed).
export function senderUrl(sender) {
  if (sender && typeof sender.frameId === "number" && sender.frameId !== 0) return "";
  if (sender && sender.origin === "null") return "";
  const url = sender && sender.tab && sender.tab.url;
  if (!url) return "";
  if (!url.startsWith("http://") && !url.startsWith("https://")) return "";
  return url;
}



// B1: fill-time origin is scheme+host+port (originOf, shared in url.js).
// A credential saved on https://example.com must NOT fill on
// http://example.com — a network attacker can serve the plain-HTTP page
// and read the typed password. Content scripts compare location.origin.

export async function handleInlineMatches(sender) {
  const url = senderUrl(sender);
  if (!url) throw err("no matching tab", "no-match");
  const r = await send("bridge.match", { url });
  let data = {};
  try {
    data = JSON.parse(r.payload || "{}");
  } catch {
    data = {};
  }
  // B4 projection, G24: the merged match response carries a vaults
  // array and display names for popup chips; the PAGE principal gets
  // match fields only. Vault names never cross to inline; it learns
  // at most that more than one vault contributed.
  const matches = (data.matches || []).map((m) => ({
    id: m.id,
    name: m.name,
    username: m.username,
    favorite: m.favorite,
    // TOTP presence + window length (metadata, like favorite) so inline
    // rows can render the countdown ring; the seed itself never crosses.
    totp: m.totp === true,
    // Daemon periods are positive integers; a hostile/garbage value must not
    // reach the ring math (negative or fractional values poison the sweep).
    totp_period: clampTotpPeriod(m.totp_period),
    vault_slug: m.vault_slug,
  }));
  return JSON.stringify({
    matches,
    multiVault: new Set(matches.map((m) => m.vault_slug).filter(Boolean)).size > 1,
  });
}

// ── Two-step fill sessions (tabId -> origin-pinned short-TTL session) ──
const pendingFillSessions = new Map();
const SESSION_STORAGE_KEY = "baluard_pending_fill_sessions";

function persistPendingSessions() {
  if (!chrome.storage?.session?.set) return;
  try {
    const obj = {};
    const now = Date.now();
    for (const [k, v] of pendingFillSessions.entries()) {
      if (v && v.expiresAt > now) obj[String(k)] = v;
    }
    chrome.storage.session.set({ [SESSION_STORAGE_KEY]: obj }).catch?.(() => {});
  } catch {
    // Best-effort SW-restart persistence.
  }
}

async function restorePendingFillSession(tabId, url) {
  if (!chrome.storage?.session?.get) return null;
  try {
    const data = await chrome.storage.session.get([SESSION_STORAGE_KEY]);
    const map = data?.[SESSION_STORAGE_KEY];
    const s = map?.[String(tabId)];
    if (!s) return null;
    pendingFillSessions.set(tabId, s);
    return getPendingFillSession(tabId, url);
  } catch {
    return null;
  }
}

function unconcealedCustomFields(fields) {
  if (!Array.isArray(fields)) return [];
  return fields.filter((f) => {
    if (!f) return false;
    const t = String(f.field_type || f.type || "").toLowerCase();
    return t !== "hidden" && !f.concealed;
  });
}

export function setPendingFillSession(tabId, session) {
  if (tabId == null || !session || !session.id || !session.origin) return;
  const ttlMs = Number(session.ttlMs) > 0 ? Number(session.ttlMs) : 60000;
  pendingFillSessions.set(tabId, {
    id: session.id,
    vaultSlug: session.vaultSlug || "",
    origin: session.origin,
    needPassword: Boolean(session.needPassword),
    needTotp: Boolean(session.needTotp),
    hasPassword: session.hasPassword !== undefined ? Boolean(session.hasPassword) : Boolean(session.needPassword),
    hasTotp: session.hasTotp !== undefined ? Boolean(session.hasTotp) : Boolean(session.needTotp),
    armed: session.armed !== undefined ? Boolean(session.armed) : true,
    autoSubmit: Boolean(session.autoSubmit),
    expiresAt: Date.now() + ttlMs,
  });
  persistPendingSessions();
}

export function getPendingFillSession(tabId, url) {
  const session = pendingFillSessions.get(tabId);
  if (!session) return null;
  if (Date.now() > session.expiresAt) {
    pendingFillSessions.delete(tabId);
    persistPendingSessions();
    return null;
  }
  if (!url || originOf(url) !== session.origin) {
    // Origin changed: fail closed and discard session.
    pendingFillSessions.delete(tabId);
    persistPendingSessions();
    return null;
  }
  if (!session.armed) return null;
  if (!session.needPassword && !session.needTotp) {
    pendingFillSessions.delete(tabId);
    persistPendingSessions();
    return null;
  }
  return session;
}

export function clearPendingFillSession(tabId) {
  pendingFillSessions.delete(tabId);
  persistPendingSessions();
}

async function resumePendingFill(tabId, url, session) {
  // Strictly one-shot across navigations: clear before pushing so a
  // subsequent same-origin page load can never re-push credentials.
  clearPendingFillSession(tabId);
  try {
    let cred = {};
    if (session.needPassword) {
      const r = await send("vault.get", { id: session.id, url, vault_slug: session.vaultSlug });
      cred = JSON.parse(r.payload || "{}");
    }
    let totpCode = "";
    if (session.needTotp) {
      try {
        const t = await send("cipher.totp_code", { id: session.id, url, vault_slug: session.vaultSlug });
        totpCode = JSON.parse(t.payload || "{}").code || "";
      } catch {
        totpCode = "";
      }
    }
    const payload = {
      type: "baluard-inline-fill",
      kind: session.needPassword ? "login" : "totp",
      expectedOrigin: session.origin,
      totpCode,
      autoSubmit: session.autoSubmit,
      autoResume: true,
      credential: {
        username: "",
        password: cred.password || "",
        totpCode,
        custom_fields: unconcealedCustomFields(cred.custom_fields),
      },
    };
    chrome.tabs.sendMessage(tabId, payload, { frameId: 0 }).catch?.(() => {});
  } catch {
    clearPendingFillSession(tabId);
  }
}

export async function handleInlineFill(sender, id, mode, hasTotpField, vaultSlug) {
  const url = senderUrl(sender);
  if (!url) throw err("no matching tab", "no-match");
  if (typeof id !== "string" || id.length === 0) throw err("missing id", "proto");
  // Code-only mode (2FA page): the push carries NO login secrets. Payload
  // minimization happens HERE, in the SW — never trusted to the content
  // script's discretion (B4: gate on what crosses the boundary).
  const totpOnly = mode === "totp";
  let cred = {};
  if (!totpOnly) {
    // Fetch the single credential (Decision 7 allowlist: one at a time).
    // B3: the page URL rides along so the DAEMON enforces the URI match
    // server-side with the same matcher bridge.match uses — a compromised
    // extension page cannot fetch a credential for an unrelated site.
    const r = await send("vault.get", { id, url, vault_slug: vaultSlug || "" });
    try {
      cred = JSON.parse(r.payload || "{}");
    } catch {
      cred = {};
    }
  }
  // Produce a TOTP code when the page can consume it, when the user asked
  // for code-only fill, or when copyTotp is on AND the entry actually has
  // TOTP (Bitwarden-style: the code rides the clipboard to step 2 of a
  // two-step login). Entries without TOTP are never probed.
  const copyTotp = await settingEnabled("copyTotp");
  const autoSubmit = await settingEnabled("autoSubmit");
  const wantsTotp =
    totpOnly || hasTotpField === true || (copyTotp && Boolean(cred.totp));
  let totpCode = "";
  let copied = false;
  let clipboardFallback = false;
  let copyFailed = false;
  if (wantsTotp) {
    try {
      const t = await send("cipher.totp_code", { id, url, vault_slug: vaultSlug || "" });
      totpCode = JSON.parse(t.payload || "{}").code || "";
    } catch {
      totpCode = "";
    }
    // The SW owns the clipboard write: the code never round-trips through a
    // content-script message to get copied (B1-B8 pattern). Firefox has no
    // offscreen doc, so signal the fallback and let inline.js write directly.
    if (totpCode && copyTotp) {
      try {
        const res = await clipboardCopy(totpCode);
        if (res === "fallback") clipboardFallback = true;
        else copied = true;
      } catch (e) {
        // Fail visibly: a silent copy means the user pastes a stale or
        // missing code into the login form.
        console.warn("[baluard] clipboard copy failed:", String(e));
        copied = false;
        copyFailed = true;
      }
    }
  }
  const expectedOrigin = originOf(url);
  const payload = totpOnly
    ? { kind: "totp", expectedOrigin, totpCode, copied, clipboardFallback, copyFailed, autoSubmit }
    : {
        kind: "login",
        expectedOrigin,
        credential: {
          username: cred.username || "",
          password: cred.password || "",
          totpCode,
          custom_fields: unconcealedCustomFields(cred.custom_fields),
        },
        copied,
        clipboardFallback,
        copyFailed,
        autoSubmit,
      };
  // Push the fill to the requesting tab only (B5: pinned to the exact
  // frame the request came from). Content script re-checks the ORIGIN at
  // fill time (fill-time origin re-check, Decision 9).
  chrome.tabs.sendMessage(
    sender.tab.id,
    { type: "baluard-inline-fill", ...payload },
    { frameId: sender.frameId ?? 0 }
  );
  if (!totpOnly && sender.tab.id != null) {
    setPendingFillSession(sender.tab.id, {
      id,
      vaultSlug: vaultSlug || "",
      origin: expectedOrigin,
      needPassword: false,
      needTotp: false,
      hasPassword: Boolean(cred.password),
      hasTotp: Boolean(cred.totp),
      armed: false,
      autoSubmit,
    });
  }
  return JSON.stringify({ filled: true });
}

// semver-ish compare (only needs major.minor.patch). Returns <0, 0, >0.
export function compareVersions(a, b) {
  const pa = String(a).split(".").map(Number);
  const pb = String(b).split(".").map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x !== y) return x - y;
  }
  return 0;
}

// ── Popup / content-script message routing ──
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // The extension's own origin base (invariant): chrome-extension://<id>/ on
  // Chromium, moz-extension://<uuid>/ on Firefox.
  const ownBase = chrome.runtime.getURL("");
  if (!msg || typeof msg.action !== "string") return;

  // B4 privilege split, enforced BEFORE anything else:
  //   extension-origin page        => extension-owned page (popup/offscreen).
  //                                  Full routing. An origin check, not a
  //                                  surface check: Firefox sets sender.tab
  //                                  on extension pages living in tabs (its
  //                                  tab-borne popups/options), and a web
  //                                  page can never claim the extension's
  //                                  moz-extension origin.
  //   sender.tab present           => content script inside a page
  //                                  principal. ONLY the two inline routes
  //                                  are allowed; everything else is dropped
  //                                  (a page-compromised path must not reach
  //                                  vault.get/vault.add from a tab).
  //   anything else                => dropped.
  const fromExtensionPage =
    sender &&
    sender.id === chrome.runtime.id &&
    typeof sender.url === "string" &&
    // getURL("") is the extension's own origin base on every engine
    // (chrome-extension://<id>/ on Chromium, moz-extension://<uuid>/ on
    // Firefox, where runtime.id is the addon id and the uuid differs).
    sender.url.startsWith(ownBase);
  const fromContentScript = !fromExtensionPage && !!(sender && sender.tab);
  if (!fromContentScript && !fromExtensionPage) {
    console.warn("[baluard-sw] dropped message from unknown sender");
    return false;
  }
  if (
    fromContentScript &&
    msg.action !== "inline.matches" &&
    msg.action !== "inline.fill" &&
    msg.action !== "inline.stepPending" &&
    msg.action !== "inline.passkeys" &&
    msg.action !== "inline.pickPasskey" &&
    msg.action !== "passkey.createRequest" &&
    msg.action !== "passkey.getRequest" &&
    msg.action !== "passkey.abortRequest"
  ) {
    console.warn(
      "[baluard-sw] dropped non-inline action from content script:",
      msg.action
    );
    return false;
  }

  // B7: the version-skew gate now lives inside send() (single choke point
  // covering direct callers too). Non-ping actions route through it and
  // surface code "version-skew" from there.
  // Local action: clipboard copy via offscreen document (service worker has
  // no DOM). Auto-clears after 20s (review M2). Extension pages only — the
  // B4 split above already dropped any content-script clipboard-copy.
  if (msg.action === "clipboard-copy") {
    clipboardCopy(msg.text)
      .then((r) =>
        sendResponse(r === "fallback" ? { ok: true, fallback: true } : { ok: true })
      )
      .catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  // Inline autofill routes (sender-gated; see handleInline* above).
  // B2: `sender` is now actually bound — the parameter used to be named
  // `_sender`, so these routes threw ReferenceError and never ran.
  if (msg.action === "inline.matches" && sender && sender.tab) {
    handleInlineMatches(sender)
      .then((payload) => sendResponse({ ok: true, payload }))
      .catch((e) => sendResponse({ ok: false, error: e.message, code: e.code }));
    return true;
  }
  if (msg.action === "inline.fill" && sender && sender.tab) {
    handleInlineFill(sender, msg.id, msg.mode, msg.hasTotpField, msg.vault_slug)
      .then((payload) => sendResponse({ ok: true, payload }))
      .catch((e) => sendResponse({ ok: false, error: e.message, code: e.code }));
    return true;
  }
  if (msg.action === "inline.stepPending" && sender && sender.tab && (sender.frameId ?? 0) === 0) {
    const existing = pendingFillSessions.get(sender.tab.id);
    if (existing && Date.now() <= existing.expiresAt) {
      const url = senderUrl(sender);
      if (!url || originOf(url) !== existing.origin) {
        clearPendingFillSession(sender.tab.id);
      } else if (!existing.armed) {
        existing.armed = true;
        existing.needPassword = existing.hasPassword && Boolean(msg.needPassword);
        existing.needTotp = existing.hasTotp && Boolean(msg.needTotp);
      } else {
        existing.needPassword = existing.needPassword && Boolean(msg.needPassword);
        existing.needTotp = existing.needTotp && Boolean(msg.needTotp);
      }
      if (!existing.needPassword && !existing.needTotp) {
        clearPendingFillSession(sender.tab.id);
      } else {
        persistPendingSessions();
      }
    }
    sendResponse({ ok: true });
    return false;
  }
  // Passkey ceremony routes (sender-gated content scripts). The client
  // answers "accepted" synchronously; results push over the bridge port.
  const passkeyRoute =
    (msg.action === "passkey.createRequest" && (() => PASSKEY_CLIENT.handleCreateRequest(sender, msg))) ||
    (msg.action === "passkey.getRequest" && (() => PASSKEY_CLIENT.handleGetRequest(sender, msg))) ||
    (msg.action === "passkey.abortRequest" && (() => PASSKEY_CLIENT.handleAbortRequest(sender, msg.sessionId))) ||
    (msg.action === "inline.passkeys" && (() => PASSKEY_CLIENT.handleInlinePasskeys(sender))) ||
    (msg.action === "inline.pickPasskey" &&
      (() => PASSKEY_CLIENT.handleInlinePick(sender, msg.credential_id)));
  if (passkeyRoute && sender && sender.tab) {
    const run = async () => {
      // abortRequest must always run. Every other route refuses while the
      // feature is off so already-injected tabs stop intercepting without
      // waiting for the next navigation.
      if (msg.action !== "passkey.abortRequest" && !(await passkeysEnabled())) {
        return { error: "NotAllowedError" };
      }
      return passkeyRoute();
    };
    run()
      .then((payload) => sendResponse({ ok: true, payload }))
      .catch((e) => sendResponse({ ok: false, error: e.message, code: e.code }));
    return true;
  }
  // Popup diagnostics (extension-origin pages, full routing per B4).
  if (fromExtensionPage && msg.action === "passkey.diagnostics") {
    handlePasskeyDiagnostics()
      .then((payload) => sendResponse({ ok: true, payload }))
      .catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  // Popout ceremony UI (extension-origin pages, full routing per B4).
  if (
    fromExtensionPage &&
    (msg.action === "passkey.ui.state" || msg.action === "passkey.ui.decide")
  ) {
    handlePasskeyUi(msg)
      .then((r) => sendResponse(r))
      .catch((e) => sendResponse({ ok: false, error: e.message }));
    return true;
  }
  send(msg.action, msg.payload || {})
    .then((r) => sendResponse({ ok: true, payload: r.payload }))
    .catch((e) => sendResponse({ ok: false, error: e.message, code: e.code }));
  return true; // async
});

// ── Clipboard via offscreen document (review M2) ──
// The service worker has no DOM, so navigator.clipboard is unavailable. We
// create a hidden offscreen document that writes to the clipboard; the
// offscreen doc owns the auto-clear timer (configurable, see
// clipboardClearSeconds) and survives SW restarts.

export async function clipboardCopy(text) {
  // B8: Firefox has no chrome.offscreen. The copy must run in the popup
  // context (user gesture + document focus satisfy navigator.clipboard);
  // signal the fallback to the caller instead of throwing.
  if (!chrome.offscreen || !chrome.offscreen.createDocument) {
    return "fallback";
  }
  const clearSeconds = await getClipboardClearSeconds();
  await ensureOffscreen();
  const resp = await chrome.runtime.sendMessage({
    action: "offscreen-copy",
    target: "offscreen",
    text,
    clearSeconds,
  });
  // The offscreen doc answers {ok:false, error} when the write was refused
  // (an unfocused document cannot use the async Clipboard API). The old
  // code ignored the answer and reported a copy that never happened.
  if (!resp || resp.ok !== true) {
    throw new Error("clipboard write refused: " + JSON.stringify(resp));
  }
}

// Chrome 116+ exposes runtime.getContexts; offscreen.hasDocument() only
// exists from Chrome 150. Getting this wrong makes every copy AFTER the
// first one fail: createDocument() rejects when a document already exists.
async function hasOffscreenDocument() {
  if (chrome.runtime?.getContexts) {
    const contexts = await chrome.runtime.getContexts({
      contextTypes: ["OFFSCREEN_DOCUMENT"],
      documentUrls: [chrome.runtime.getURL("offscreen.html")],
    });
    return contexts.length > 0;
  }
  if (chrome.offscreen?.hasDocument) return chrome.offscreen.hasDocument();
  if (self.clients?.matchAll) {
    const clients = await self.clients.matchAll();
    return clients.some((c) => c.url.includes("offscreen.html"));
  }
  return false;
}

// Concurrent copies must not create the document twice: the second
// createDocument() rejects ("Only a single offscreen document may be
// created") and the copy is lost.
let creatingOffscreen = null;
export async function ensureOffscreen() {
  // Serialize on the creation promise FIRST: a probe that resolves after
  // another caller's createDocument() settled can carry a stale "no
  // document" answer and would double-create.
  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }
  if (await hasOffscreenDocument()) return;
  // A creator may have appeared while the probe was pending.
  if (creatingOffscreen) {
    await creatingOffscreen;
    return;
  }
  creatingOffscreen = chrome.offscreen.createDocument({
    url: "offscreen.html",
    reasons: ["CLIPBOARD"],
    justification: "Copy passwords and TOTP codes for autofill; service worker has no DOM.",
  });
  try {
    await creatingOffscreen;
  } catch (e) {
    // A concurrent creator won (or the probe was stale): the document may
    // exist now, which is the state we needed. Anything else still fails.
    if (await hasOffscreenDocument()) return;
    throw e;
  } finally {
    creatingOffscreen = null;
  }
}

// ── Toolbar badge: match count for the active tab ──
// Pure browser-native badge API; zero DOM injection, zero attack surface.
// Updates on tab activation + navigation. Queries bridge.match for the URL.
// Debounced: a burst of tab updates (slow-loading page firing many progress
// events) collapses to one lookup.

// Badge decision for one tab: a count of matching logins, nothing otherwise.
// The ADR 0095 always-on interception marker ("PK") was dropped 2026-11-26:
// on vaults without matching items it read as an error state, so the badge
// only claims a site when the vault can actually fill it. Pure so the unit
// tests pin the count behavior.
export function passkeyBadge(matchCount) {
  if (matchCount > 0) return { text: String(matchCount), color: "#0a7" };
  return { text: "", color: "" };
}

const badgeTimers = new Map();
function updateBadgeForTab(tabId, url) {
  const pending = badgeTimers.get(tabId);
  if (pending) {
    clearTimeout(pending);
    badgeTimers.delete(tabId);
  }
  if (!url || (!url.startsWith("http://") && !url.startsWith("https://"))) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }
  badgeTimers.set(
    tabId,
    setTimeout(() => {
      badgeTimers.delete(tabId);
      send("bridge.match", { url })
        .then((msg) => {
          // The internal send resolves the whole NMH message ({ok, payload});
          // only .payload is the JSON string (found by e2e: parsing the message
          // object threw, so the badge silently never rendered).
          const raw = typeof msg === "string" ? msg : (msg && msg.payload) || "{}";
          const n = (JSON.parse(raw || "{}").matches || []).length;
          const { text, color } = passkeyBadge(n);
          chrome.action.setBadgeText({ tabId, text });
          if (color) chrome.action.setBadgeBackgroundColor({ tabId, color });
        })
        .catch((e) => {
          console.warn("[baluard-badge] match failed:", e?.message);
          const { text, color } = passkeyBadge(0);
          chrome.action.setBadgeText({ tabId, text });
          if (color) chrome.action.setBadgeBackgroundColor({ tabId, color });
        });
    }, 250),
  );
}

chrome.tabs?.onActivated?.addListener((info) => {
  chrome.tabs.get(info.tabId, (tab) => {
    if (chrome.runtime.lastError) return;
    updateBadgeForTab(info.tabId, tab.url);
  });
});

chrome.tabs?.onUpdated?.addListener((tabId, change, tab) => {
  // change.url is permission-gated to the "tabs" permission (which we
  // deliberately do not request); the Tab argument's url IS populated by our
  // host permissions, so the badge must read from there. Found by e2e:
  // with change.url empty the badge silently never updated on navigation.
  if (tab && tab.active && tab.url) {
    updateBadgeForTab(tabId, tab.url);
  }
  if (change && change.status === "complete" && tab && tab.url) {
    const session = getPendingFillSession(tabId, tab.url);
    if (session) {
      resumePendingFill(tabId, tab.url, session);
    } else if (!pendingFillSessions.has(tabId)) {
      restorePendingFillSession(tabId, tab.url).then((restored) => {
        if (restored) resumePendingFill(tabId, tab.url, restored);
      });
    }
  }
});

chrome.tabs?.onRemoved?.addListener((tabId) => {
  clearPendingFillSession(tabId);
});

// ── Inline autofill: dynamic content-script registration ──
// The inline dropdown script is registered ONLY while the inlineAutofill
// setting is on, and persists across sessions (no re-registration dance on
// every SW wake). Zero page surface when the setting is off.
// Top-frame only (allFrames: false — Decision 9 C3/D1).
const INLINE_SCRIPT_ID = "baluard-inline";
const SETTINGS_KEY = "settings";

// Read a boolean setting, default ON (mirrors DEFAULT_SETTINGS in
// settings.js: absent key means enabled).
async function readSettings() {
  try {
    return await chrome.storage.local.get([SETTINGS_KEY]).then((r) => ({
      ...DEFAULT_SETTINGS,
      ...(r[SETTINGS_KEY] || {}),
    }));
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

async function settingEnabled(name) {
  const settings = await readSettings();
  return settings[name] === true;
}

// Clipboard auto-clear seconds, validated by settings.js
// normalizeClearSeconds. background.js is esbuild-bundled (see
// vite.config.js), so importing the shared helper is safe.
async function getClipboardClearSeconds() {
  try {
    return normalizeClearSeconds((await readSettings()).clipboardClearSeconds);
  } catch {
    return 60;
  }
}

async function syncInlineScript() {
  if (!chrome.scripting?.registerContentScripts) return; // API unavailable
  const settings = await readSettings();
  // Default ON (settings.js DEFAULT_SETTINGS mirrors this).
  const enabled = settings.inlineAutofill !== false;
  try {
    const registered = await chrome.scripting.getRegisteredContentScripts();
    const exists = registered.some((s) => s.id === INLINE_SCRIPT_ID);
    if (enabled && !exists) {
      await chrome.scripting.registerContentScripts([
        {
          id: INLINE_SCRIPT_ID,
          js: ["inline.js"],
          matches: ["http://*/*", "https://*/*"],
          runAt: "document_idle",
          allFrames: false,
          persistAcrossSessions: true,
        },
      ]);
    } else if (!enabled && exists) {
      await chrome.scripting.unregisterContentScripts({ ids: [INLINE_SCRIPT_ID] });
    }
  } catch (e) {
    console.error("[baluard] inline script sync failed:", e);
  }
}

chrome.storage?.onChanged?.addListener((changes, area) => {
  if (area === "local" && changes[SETTINGS_KEY]) {
    syncInlineScript();
    syncPasskeyScripts();
    const { newValue } = changes[SETTINGS_KEY];
    // Default-manager flips only: unchanged settings never re-clear the
    // browser's own privacy override.
    if (
      (changes[SETTINGS_KEY].oldValue?.defaultPasswordManager ?? DEFAULT_SETTINGS.defaultPasswordManager) !==
      (newValue?.defaultPasswordManager ?? DEFAULT_SETTINGS.defaultPasswordManager)
    ) {
      applyDefaultPasswordManager(newValue);
    }
  }
});

// ── Passkey ceremonies (WebAuthn interception, ADR 0095 browser) ──
// The client module owns ceremony orchestration; this block owns the
// browser wiring: content-script registration (page script in MAIN world +
// bridge in the isolated world), the bridge runtime port, message routing
// and tab-lifecycle cleanup.
const PASSKEY_CLIENT = createPasskeyClient(send);
const PASSKEY_PAGE_SCRIPT_ID = "baluard-passkey-page";
const PASSKEY_BRIDGE_SCRIPT_ID = "baluard-passkey-bridge";
const PASSKEY_SCRIPT_MATCHES = ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"];
// The exact registration contract. persistAcrossSessions entries survive
// extension updates, so getRegisteredContentScripts can report whatever an
// OLDER release registered; every sync compares fields and repairs drift —
// an id-present check alone would pin stale matches/world forever.
const PASSKEY_SCRIPT_SPECS = [
  {
    id: PASSKEY_PAGE_SCRIPT_ID,
    js: ["passkey-page.js"],
    matches: PASSKEY_SCRIPT_MATCHES,
    runAt: "document_start",
    world: "MAIN",
    allFrames: false,
    persistAcrossSessions: true,
  },
  {
    id: PASSKEY_BRIDGE_SCRIPT_ID,
    js: ["passkey-bridge.js"],
    matches: PASSKEY_SCRIPT_MATCHES,
    runAt: "document_start",
    allFrames: false,
    persistAcrossSessions: true,
  },
];

// Echo defaults: engines may omit default-valued fields instead of echoing
// them, and an omitted field must not read as drift (or every sync would
// unregister/re-register in a loop). Keys the spec deliberately omits —
// world on the bridge, css/excludeMatches everywhere — are drift when a
// persisted entry carries a non-default value.
const REGISTRATION_ECHO_DEFAULTS = {
  world: "ISOLATED",
  allFrames: false,
  persistAcrossSessions: true,
  runAt: "document_idle",
};

function registrationMatchesSpec(entry, spec) {
  for (const key of Object.keys(spec)) {
    if (key === "id") continue;
    const got = entry[key] ?? REGISTRATION_ECHO_DEFAULTS[key];
    if (JSON.stringify(got) !== JSON.stringify(spec[key])) return false;
  }
  for (const key of ["world", "css", "excludeMatches"]) {
    if (key in spec) continue;
    const got = entry[key] ?? REGISTRATION_ECHO_DEFAULTS[key];
    const want = REGISTRATION_ECHO_DEFAULTS[key];
    if (JSON.stringify(got) !== JSON.stringify(want)) return false;
  }
  return true;
}

chrome.runtime.onConnect?.addListener((port) => {
  if (port.name === "baluard-passkey") PASSKEY_CLIENT.onBridgePort(port);
});

chrome.windows?.onRemoved?.addListener((windowId) => {
  PASSKEY_CLIENT.popoutClosed(windowId);
});

chrome.tabs?.onRemoved?.addListener((tabId) => PASSKEY_CLIENT.cleanupTab(tabId));
chrome.tabs?.onUpdated?.addListener((tabId, change) => {
  // A real NAVIGATION invalidates the tab's pending ceremonies (the page
  // world and its ports died with the old document). Chromium reports
  // status=loading for SPA pushState url changes too, so changeInfo alone
  // cannot discriminate: only treat it as a navigation when the bridge
  // port is already gone, because the port dies with the old document.
  if (change.status === "loading" && !PASSKEY_CLIENT.hasTabPort(tabId)) {
    // Wake window: the bridge reconnect lands at delay 0, so a loading
    // event seen before the parked restore settled is more likely a wake
    // phantom than a navigation. A real navigation still converges - the
    // new document's HELLO supersedes the stale session.
    if (!PASSKEY_CLIENT.restoreSettled()) return;
    PASSKEY_CLIENT.cleanupTab(tabId);
  }
});

// Popout (popup.html#/passkey/<session>) reads and decides.
async function handlePasskeyUi(msg) {
  if (msg.action === "passkey.ui.state") {
    return { ok: true, payload: PASSKEY_CLIENT.uiState(msg.sessionId) };
  }
  if (msg.action === "passkey.ui.decide") {
    const r = await PASSKEY_CLIENT.uiDecide(msg.sessionId, msg.decision);
    return r && r.error ? { ok: false, error: r.error } : { ok: true, payload: r };
  }
  return null;
}

// Serialized: overlapping runs raced registerContentScripts (duplicate-id
// errors) and any error flipped the user's opt-in off. One chain, ever.
let passkeySyncChain = Promise.resolve();
let passkeyScriptsRegistered = false;

// Ground truth for the popup diagnostics: the flag records whether the
// content scripts are actually registered, so transient registration
// failures surface in diagnostics instead of failing silently.
function setPasskeyScriptsRegistered(v) {
  passkeyScriptsRegistered = v;
}

function syncPasskeyScripts() {
  passkeySyncChain = passkeySyncChain.catch(() => {}).then(syncPasskeyScriptsOnce);
  return passkeySyncChain;
}
// Popup diagnostics payload: registration state, the session-keyed pkTrail,
// and the version stack (extension / NMH / protocol). Exported for tests.
export async function handlePasskeyDiagnostics() {
  const settings = await readSettings();
  let registered = [];
  try {
    const all = await chrome.scripting.getRegisteredContentScripts();
    registered = all
      .filter(
        (s) => s.id === PASSKEY_PAGE_SCRIPT_ID || s.id === PASSKEY_BRIDGE_SCRIPT_ID
      )
      .map((s) => ({
        id: s.id,
        js: s.js,
        matches: s.matches,
        runAt: s.runAt || null,
        world: s.world || null,
        allFrames: Boolean(s.allFrames),
      }));
  } catch {}
  let pkTrail = [];
  try {
    const stored = await chrome.storage.session.get("pkTrail");
    pkTrail = Array.isArray(stored.pkTrail) ? stored.pkTrail : [];
  } catch {}
  let worldUnsupported = false;
  try {
    const flag = await chrome.storage.local.get("passkeysWorldUnsupported");
    worldUnsupported = flag.passkeysWorldUnsupported === true;
  } catch {}
  return {
    enabled: settings.enablePasskeys === true,
    worldUnsupported,
    registered,
    pkTrail,
    versions: {
      extension: chrome.runtime.getManifest().version,
      nmh: nmhVersion,
      proto: protoVersion,
    },
  };
}

// Exported for unit tests (esbuild IIFE strips it from the bundle).
export function passkeyRegistrationVerified() {
  return passkeyScriptsRegistered;
}
export { syncPasskeyScripts };

// Exported for unit tests (esbuild IIFE strips it from the bundle).
async function syncPasskeyScriptsOnce() {
  if (!chrome.scripting?.registerContentScripts) {
    setPasskeyScriptsRegistered(false);
    return;
  }
  const settings = await readSettings();
  const enabled = settings.enablePasskeys === true;
  const registered = await chrome.scripting.getRegisteredContentScripts();
  const hasPage = registered.some((s) => s.id === PASSKEY_PAGE_SCRIPT_ID);
  const hasBridge = registered.some((s) => s.id === PASSKEY_BRIDGE_SCRIPT_ID);
  if (!enabled) {
    setPasskeyScriptsRegistered(false);
    const stale = [hasPage && PASSKEY_PAGE_SCRIPT_ID, hasBridge && PASSKEY_BRIDGE_SCRIPT_ID].filter(Boolean);
    if (stale.length > 0) {
      try {
        await chrome.scripting.unregisterContentScripts({ ids: stale });
      } catch (e) {
        console.error("[baluard] passkey script unregister failed:", e);
      }
    }
    // Restore natives in tabs whose page script is still live.
    if (hasPage || hasBridge) {
      const tabs = await chrome.tabs.query({ url: ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"] });
      for (const t of tabs) {
        try {
          await chrome.tabs.sendMessage(t.id, { type: "baluard-passkey-destroy" });
        } catch {}
      }
    }
    try {
      await chrome.storage.session.remove("passkeysInjected");
    } catch {}
    await PASSKEY_CLIENT.clearParked();
    return;
  }
  try {
    const byId = new Map(registered.map((r) => [r.id, r]));
    for (const spec of PASSKEY_SCRIPT_SPECS) {
      const cur = byId.get(spec.id);
      if (cur && registrationMatchesSpec(cur, spec)) continue;
      if (cur) {
        try {
          await chrome.scripting.unregisterContentScripts({ ids: [spec.id] });
        } catch (e) {
          console.error("[baluard] passkey script unregister failed:", e);
        }
      }
      await chrome.scripting.registerContentScripts([spec]);
    }
    await chrome.storage.local.remove("passkeysWorldUnsupported");
  } catch (e) {
    // Firefox < 128 rejects world MAIN on registered scripts; only that
    // true support gap reverts the setting — a transient error must leave
    // the user's opt-in alone and retry on the next settings change.
    const message = String((e && e.message) || e);
    setPasskeyScriptsRegistered(false);
    if (!/world/i.test(message)) {
      console.error("[baluard] passkey registration failed:", e);
      return;
    }
    console.error("[baluard] passkey registration unsupported:", e);
    await chrome.storage.local.set({ passkeysWorldUnsupported: true });
    await updateSettingsLocal({ enablePasskeys: false });
    return;
  }
  setPasskeyScriptsRegistered(true);
  // Inject into live tabs once per browser session: registration already
  // covers future documents, and re-running on every unrelated settings
  // change re-executed the MAIN-world script in every open tab.
  let injected = false;
  try {
    injected = (await chrome.storage.session.get("passkeysInjected")).passkeysInjected === true;
  } catch {}
  if (!injected) {
    const tabs = await chrome.tabs.query({ url: ["https://*/*", "http://localhost/*", "http://127.0.0.1/*"] });
    for (const t of tabs) {
      try {
        await chrome.scripting.executeScript({ target: { tabId: t.id }, files: ["passkey-page.js"], world: "MAIN" });
        await chrome.scripting.executeScript({ target: { tabId: t.id }, files: ["passkey-bridge.js"] });
      } catch {}
    }
    try {
      await chrome.storage.session.set({ passkeysInjected: true });
    } catch {}
  }
}

// enablePasskeys defaults ON for fresh installs (1Password/Bitwarden
// parity, ADR 0095): stored values always win, so installs that turned the
// setting off stay off. Unlike the session-scoped settings, read the flag
// through the merged defaults, never settingEnabled().
async function passkeysEnabled() {
  const settings = await readSettings();
  return settings.enablePasskeys === true;
}

// storage.set wrapper for background-side writes (settings.js updateSettings
// targets the popup context; keep one merge shape here).
async function updateSettingsLocal(patch) {
  const settings = await readSettings();
  await chrome.storage.local.set({ [SETTINGS_KEY]: { ...settings, ...patch } });
}

// Support flag write-back lives in syncPasskeyScripts (storage), so no
// dedicated message route is needed here.

// ── Default password manager (chrome.privacy; 1Password General-toggle parity) ──
// ON turns the browser's offer-to-save prompt off (passwordSavingEnabled —
// the only password property the API ships; PasswordManagerEnabled is the
// enterprise policy name) so only Baluard asks to save. OFF clears the
// override — never force-on, because the user may have disabled the
// built-in manager themselves before installing. Matches 1Password's
// shipped pattern exactly (set {value:false} / clear({})).
async function applyDefaultPasswordManager(settings) {
  const ctrl = chrome.privacy?.services?.passwordSavingEnabled;
  if (!ctrl) return;
  try {
    if (settings?.defaultPasswordManager === true) await ctrl.set({ value: false });
    else await ctrl.clear({});
  } catch (e) {
    console.error("[baluard] default-manager control failed:", e);
  }
}

// Connect on worker start.
connect();
syncInlineScript();
syncPasskeyScripts();
// Startup applies the control only when the setting is ON (the MV3 worker
// wakes many times a day; the off case must not re-clear the browser pref
// every wake — the storage-change handler owns transitions).
readSettings().then(async (s) => {
  if (s.defaultPasswordManager === true) {
    applyDefaultPasswordManager(s);
    return;
  }
  // A clear() that failed while the worker was asleep leaves our control
  // holding the browser pref with the setting off. Reconcile from the real
  // control state instead of re-clearing on every wake: release only what
  // we still hold; foreign or policy control is left alone. The flip
  // handler owns transitions; this heals its rare failure on the next wake.
  const ctrl = chrome.privacy?.services?.passwordSavingEnabled;
  if (!ctrl?.get) return;
  try {
    const cur = await ctrl.get({});
    if (cur.levelOfControl === "controlled_by_this_extension") await ctrl.clear({});
  } catch (e) {
    console.error("[baluard] default-manager reconcile failed:", e);
  }
});
