// Desktop self-update (D79). Thin Tauri wrappers plus the pure pieces the
// tests pin: the opt-out store, the startup jitter, and the background
// schedule. The updater binary logic lives in src-tauri/src/updater.rs.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { persistDesktopPrefs } from "./prefsSync";

const OPT_OUT_KEY = "baluard.updateChecks";
const LAST_CHECK_KEY = "baluard.updateLastCheck";

// Privacy (D79): a check tells GitHub the user's IP and app version, so the
// cadence is a jittered startup probe plus a slow periodic one, and it is
// opt-out-able in Settings.
export const STARTUP_JITTER_MS = 10 * 60 * 1000;
export const CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;

export function updaterStatus() {
  return invoke("updater_status");
}

export function updaterCheck() {
  return invoke("updater_check");
}

export function updaterInstall() {
  return invoke("updater_install");
}

// Progress events ride the plugin's download callback; the caller gets an
// unlisten function it MUST clean up.
export function listenUpdateProgress(cb) {
  return listen("updater://progress", (e) => cb(e.payload));
}

export function listenMenuCheckUpdates(cb) {
  return listen("menu:check-updates", () => cb());
}

export function setUpdaterChannel(channel) {
  return invoke("set_updater_channel", { channel: channel ?? null });
}

export function autoChecksEnabled(store = window.localStorage) {
  return store.getItem(OPT_OUT_KEY) !== "off";
}

export function setAutoChecksEnabled(enabled, store = window.localStorage) {
  if (enabled) {
    store.removeItem(OPT_OUT_KEY);
  } else {
    store.setItem(OPT_OUT_KEY, "off");
  }
  if (typeof window !== "undefined" && store === window.localStorage) {
    persistDesktopPrefs({ updater_auto_checks: !!enabled });
  }
}

// Random 0..STARTUP_JITTER_MS so a fleet of users does not ping GitHub in
// the same second after launch. crypto.getRandomValues per the house rule;
// the injectable rand keeps tests deterministic.
function cryptoRand() {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] / 2 ** 32;
}

export function startupDelayMs(rand = cryptoRand) {
  return Math.floor(rand() * STARTUP_JITTER_MS);
}

export function lastCheckAt(store = window.localStorage) {
  const raw = Number(store.getItem(LAST_CHECK_KEY));
  return Number.isFinite(raw) && raw > 0 ? raw : null;
}

export function noteCheckNow(now = Date.now(), store = window.localStorage) {
  store.setItem(LAST_CHECK_KEY, String(now));
  if (typeof window !== "undefined" && store === window.localStorage) {
    persistDesktopPrefs({ updater_last_check_at: now });
  }
}

// A background check is due when the last one is older than the interval
// (or never happened). Manual checks ignore this entirely.
export function backgroundCheckDue(now = Date.now(), store = window.localStorage) {
  if (!autoChecksEnabled(store)) return false;
  const last = lastCheckAt(store);
  return last === null || now - last >= CHECK_INTERVAL_MS;
}

export function formatProgress(received, total) {
  if (!total || total <= 0) return null;
  return Math.min(100, Math.floor((received / total) * 100));
}

export function releaseChangelogEntries(notes) {
  if (!notes) return [];

  const blocks = notes.trim().split(/\n\s*\n/);
  const entries = [];
  for (const block of blocks) {
    const text = block.trim();
    if (!text) continue;

    const lines = text.split("\n");
    const isList = lines.every((line) => /^\s*[-*+]\s+/.test(line));
    if (isList) {
      for (const line of lines) {
        const entry = line.replace(/^\s*[-*+]\s+/, "").trim();
        if (entry) entries.push(entry);
      }
      continue;
    }

    entries.push(text.replace(/\s*\n\s*/g, " "));
  }

  const closing = /^As always, thanks for trying Baluard :\)$/i;
  const distribution = /^(Desktop, mobile, the browser extension, and all package channels carry|No other surfaces changed\. Desktop, mobile, the browser extension, and all package channels carry).*$/i;
  const first = entries[0]?.match(/^Baluard\s+\S+\s+is out\.?$/i);
  const filtered = entries.filter(
    (entry, index) => !(index === 0 && first) && !closing.test(entry) && !distribution.test(entry),
  );
  return filtered.length > 0 ? filtered : entries;
}
