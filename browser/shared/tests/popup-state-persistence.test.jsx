// Popup UI state persistence across close/reopen (chrome.storage.session).
//
//   - Search query survives popup close/reopen and re-runs bridge.search
//     immediately so search results and daemon search_hits stay fresh.
//   - Expanded card keys survive close/reopen and re-fetch vault.get without
//     persisting any secret values in chrome.storage.session.
//   - Scroll position survives close/reopen.
//   - Clearing search + collapsing cards removes persisted UI state.
//   - Locking the vault clears persisted UI state.

import { describe, it, expect, beforeEach, vi } from "vitest";

function installMemoryStorage(initial = {}) {
  const store = new Map(Object.entries(initial));
  return {
    get: (keys, cb) => {
      const keyList = Array.isArray(keys) ? keys : [keys];
      const out = {};
      for (const k of keyList) {
        if (store.has(k)) out[k] = store.get(k);
      }
      if (typeof cb !== "function") return Promise.resolve(out);
      cb(out);
    },
    set: (obj, cb) => {
      for (const [k, v] of Object.entries(obj)) store.set(k, v);
      if (typeof cb === "function") cb();
    },
    remove: (keys, cb) => {
      const keyList = Array.isArray(keys) ? keys : [keys];
      for (const k of keyList) store.delete(k);
      if (typeof cb === "function") cb();
    },
    _store: store,
  };
}

const SEARCH_ROWS = [
  {
    id: "a1",
    name: "Gmail",
    username: "demo@gmail.com",
    cipher_type: "login",
    favorite: true,
    vault_slug: "demo",
    vault_name: "Demo",
  },
  {
    id: "b1",
    name: "Gmail Legacy",
    username: "demo@old.example",
    cipher_type: "login",
    vault_slug: "archive",
    vault_name: "Archive",
  },
];

let localStorageMock;
let sessionStorageMock;
let sentMessages;
let vaultLocked;
let scrollToCalls;
let matchDelayMs;
const trackedWindowListeners = [];
const origAddEventListener = window.addEventListener.bind(window);
const origRemoveEventListener = window.removeEventListener.bind(window);

function cleanupWindowListeners() {
  while (trackedWindowListeners.length > 0) {
    const [type, fn, opts] = trackedWindowListeners.pop();
    origRemoveEventListener(type, fn, opts);
  }
}

async function flush(rounds = 8) {
  for (let i = 0; i < rounds; i++) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

async function mountPopup() {
  cleanupWindowListeners();
  vi.resetModules();
  document.body.innerHTML = "";
  await import("../src/popup.jsx");
  await flush();
}

function typeQuery(q) {
  const input = document.querySelector(".search-input");
  input.value = q;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  return input;
}

describe("popup UI state persistence", () => {
  beforeEach(() => {
    localStorageMock = installMemoryStorage({ onboarded: true });
    sessionStorageMock = installMemoryStorage();
    globalThis.chrome.storage.local = localStorageMock;
    globalThis.chrome.storage.session = sessionStorageMock;

    sentMessages = [];
    vaultLocked = false;
    scrollToCalls = [];
    matchDelayMs = 0;

    Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
    window.addEventListener = (type, fn, opts) => {
      trackedWindowListeners.push([type, fn, opts]);
      origAddEventListener(type, fn, opts);
    };
    window.scrollTo = (x, y) => {
      scrollToCalls.push([x, y]);
    };
    globalThis.requestAnimationFrame = (fn) => {
      fn();
      return 1;
    };

    globalThis.chrome.tabs.query = (_opts, cb) =>
      cb([{ id: 1, url: "https://unrelated.example/login" }]);
    globalThis.chrome.tabs.create = () => {};

    globalThis.chrome.runtime.sendMessage = (msg, cb) => {
      sentMessages.push(msg);
      if (msg.action === "bridge.match") {
        const respond = () => {
          if (vaultLocked) {
            cb({ ok: false, code: "locked", error: "Vault is locked" });
            return;
          }
          cb({
            ok: true,
            payload: JSON.stringify({
              matches: [],
              vaults: [{ slug: "demo", display_name: "Demo", unlocked: true, removed: false }],
              active_vault: "demo",
            }),
          });
        };
        if (matchDelayMs > 0) setTimeout(respond, matchDelayMs);
        else respond();
        return;
      }
      if (msg.action === "bridge.search") {
        if (vaultLocked) {
          cb({ ok: false, code: "locked", error: "Vault is locked" });
          return;
        }
        cb({ ok: true, payload: JSON.stringify({ matches: SEARCH_ROWS, active_vault: "demo" }) });
        return;
      }
      if (msg.action === "vault.get") {
        cb({
          ok: true,
          payload: JSON.stringify({
            username: "demo@gmail.com",
            password: "super-secret-password",
            notes: "recovery-note-xyz",
            totp: false,
          }),
        });
        return;
      }
      cb({ ok: true });
    };
  });

  it("restores search query, results, expanded card, and scroll position across reopen without storing secrets", async () => {
    await mountPopup();

    typeQuery("gma");
    await new Promise((r) => setTimeout(r, 350));
    await flush();
    expect(document.body.textContent).toContain("Gmail Legacy");

    const expandBtns = document.querySelectorAll(".btn-icon--expand");
    expect(expandBtns.length).toBeGreaterThan(0);
    expandBtns[0].click();
    await flush();
    expect(document.body.textContent).toContain("recovery-note-xyz");

    Object.defineProperty(window, "scrollY", { value: 140, configurable: true });
    window.dispatchEvent(new Event("pagehide"));

    // Verify no secrets leaked into chrome.storage.session.
    const serialized = JSON.stringify([...sessionStorageMock._store.entries()]);
    expect(serialized).not.toContain("super-secret-password");
    expect(serialized).not.toContain("recovery-note-xyz");

    // Simulate popup closing and reopening.
    sentMessages.length = 0;
    Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
    await mountPopup();

    const input = document.querySelector(".search-input");
    expect(input.value).toBe("gma");
    expect(document.body.textContent).toContain("Gmail Legacy");
    expect(document.body.textContent).toContain("recovery-note-xyz");
    const searchIdx = sentMessages.findIndex(
      (m) => m.action === "bridge.search" && m.payload.query === "gma"
    );
    const getIdx = sentMessages.findIndex(
      (m) => m.action === "vault.get" && m.payload.id === "a1"
    );
    expect(searchIdx).toBeGreaterThanOrEqual(0);
    expect(getIdx).toBeGreaterThan(searchIdx);
    expect(scrollToCalls).toContainEqual([0, 140]);
  });

  it("collapsing a card persists immediately and does not re-expand on reopen", async () => {
    await mountPopup();

    typeQuery("gma");
    await new Promise((r) => setTimeout(r, 350));
    await flush();

    const expandBtn = document.querySelector(".btn-icon--expand");
    expandBtn.click();
    await flush();
    expect(document.body.textContent).toContain("recovery-note-xyz");

    // Collapse while search remains active.
    expandBtn.click();
    await flush();
    expect(sessionStorageMock._store.get("popupUiState")?.expandedKeys).toEqual([]);

    sentMessages.length = 0;
    await mountPopup();
    expect(document.querySelector(".search-input").value).toBe("gma");
    expect(document.body.textContent).not.toContain("recovery-note-xyz");
    expect(sentMessages.some((m) => m.action === "vault.get")).toBe(false);
  });

  it("clears persisted UI state when search is cleared and cards are collapsed", async () => {
    await mountPopup();

    typeQuery("gma");
    await new Promise((r) => setTimeout(r, 350));
    await flush();

    const expandBtn = document.querySelector(".btn-icon--expand");
    expandBtn.click();
    await flush();

    expandBtn.click();
    typeQuery("");
    await flush();

    expect(sessionStorageMock._store.has("popupUiState")).toBe(false);

    await mountPopup();
    const input = document.querySelector(".search-input");
    expect(input.value).toBe("");
    expect(document.body.textContent).toContain("No logins for this site");
  });

  it("does not overwrite persisted expandedKeys if closed during boot", async () => {
    localStorageMock._store.set("last_state", { state: "ready", at: Date.now() });
    sessionStorageMock._store.set("popupUiState", {
      searchQuery: "gma",
      expandedKeys: ["demo:a1"],
      scrollY: 140,
      settingsOpen: false,
    });
    matchDelayMs = 60;

    cleanupWindowListeners();
    vi.resetModules();
    document.body.innerHTML = "";
    await import("../src/popup.jsx");
    await flush(2);

    // Close popup before refresh(true) and restore finish.
    window.dispatchEvent(new Event("pagehide"));
    expect(sessionStorageMock._store.get("popupUiState")?.expandedKeys).toEqual(["demo:a1"]);
    expect(sessionStorageMock._store.get("popupUiState")?.scrollY).toBe(140);

    // Wait for delayed match + restore to settle cleanly.
    await new Promise((r) => setTimeout(r, 80));
    await flush();
  });

  it("restores settings view across reopen and clears state on explicit refresh", async () => {
    await mountPopup();

    document.querySelector('button[aria-label="Settings"]').click();
    await flush();
    expect(sessionStorageMock._store.get("popupUiState")?.settingsOpen).toBe(true);

    await mountPopup();
    expect(document.querySelector(".settings-header")).toBeTruthy();

    document.querySelector(".settings-header .back-link").click();
    await flush();

    Object.defineProperty(window, "scrollY", { value: 120, configurable: true });
    window.dispatchEvent(new Event("pagehide"));
    expect(sessionStorageMock._store.get("popupUiState")?.scrollY).toBe(120);

    document.querySelector(".btn-secondary").click();
    await flush();
    expect(sessionStorageMock._store.has("popupUiState")).toBe(false);
  });

  it("clears persisted UI state when vault locks", async () => {
    await mountPopup();

    typeQuery("gma");
    await new Promise((r) => setTimeout(r, 350));
    await flush();

    // Vault locks while popup is closed.
    vaultLocked = true;
    await mountPopup();
    expect(document.body.textContent).not.toContain("Gmail Legacy");
    expect(sessionStorageMock._store.has("popupUiState")).toBe(false);

    // Unlock again: old search must not reappear.
    vaultLocked = false;
    await mountPopup();
    const input = document.querySelector(".search-input");
    expect(input.value).toBe("");
  });
});
