// Popup-wide entry search (bridge.search).
//
//   - No "No entries match" flash while a query is still in flight.
//   - Search rows from several vaults carry vault attribution even when the
//     site-match list is empty (multiVault reads the displayed rows).
//   - Search-picked fills send url:"" with the row's vault_slug: the
//     daemon's user-picked (no-URL) path applies because the entry was
//     chosen by the user, not matched to the page origin.

import { describe, it, expect, beforeAll } from "vitest";

function installFakeStorage(initial = {}) {
  const store = new Map(Object.entries(initial));
  globalThis.chrome.storage.local = {
    get: (keys, cb) => {
      const out = {};
      for (const k of keys) if (store.has(k)) out[k] = store.get(k);
      if (typeof cb !== "function") return Promise.resolve(out);
      cb(out);
    },
    set: (obj, cb) => {
      for (const [k, v] of Object.entries(obj)) store.set(k, v);
      cb && cb();
    },
    _store: store,
  };
  return store;
}

const store = installFakeStorage({ onboarded: true });

const sentMessages = [];
const TAB_URL = "https://unknown-site.example/login";
const SEARCH_ROWS = [
  { id: "a1", name: "Gmail", username: "demo@gmail.com", cipher_type: "login", favorite: true, vault_slug: "demo", vault_name: "Demo" },
  { id: "b1", name: "Gmail Legacy", username: "demo@old.example", cipher_type: "login", vault_slug: "archive", vault_name: "Archive" },
];

globalThis.chrome.runtime.sendMessage = (msg, cb) => {
  sentMessages.push(msg);
  if (msg.action === "bridge.match") {
    cb({
      ok: true,
      payload: JSON.stringify({
        matches: [],
        vaults: [{ slug: "demo", display_name: "Demo", unlocked: true, removed: false }],
        active_vault: "demo",
      }),
    });
    return;
  }
  if (msg.action === "bridge.search") {
    cb({ ok: true, payload: JSON.stringify({ matches: SEARCH_ROWS, active_vault: "demo" }) });
    return;
  }
  if (msg.action === "vault.get") {
    cb({ ok: true, payload: JSON.stringify({ username: "demo@gmail.com", password: "pw", totp: false }) });
    return;
  }
  cb({ ok: true });
};

globalThis.chrome.tabs.query = (_opts, cb) => cb([{ id: 1, url: TAB_URL }]);
globalThis.chrome.tabs.create = () => {};

// Must exist before popup.jsx's import-time mount probes the daemon.
await import("../src/popup.jsx");

async function flush(rounds = 6) {
  for (let i = 0; i < rounds; i++) await new Promise((r) => setTimeout(r, 0));
}

function typeQuery(q) {
  const input = document.querySelector(".search-input");
  input.value = q;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  return input;
}

describe("popup entry search", () => {
  beforeAll(async () => {
    await flush();
  });

  it("shows no empty-state flash while a query is in flight", async () => {
    typeQuery("gma");
    // Inside the 300ms debounce window: no result, no "No entries match".
    await new Promise((r) => setTimeout(r, 60));
    expect(document.body.textContent).not.toContain("No entries match");
    // Past the debounce + response: results render instead.
    await new Promise((r) => setTimeout(r, 500));
    await flush();
    expect(document.body.textContent).toContain("Gmail Legacy");
  });

  it("labels search rows with their vault across vaults", async () => {
    const labels = [...document.querySelectorAll(".match-vault")];
    expect(labels.map((l) => l.textContent)).toEqual(["Demo", "Archive"]);
  });

  it("search-picked fill omits the page URL and carries vault_slug", async () => {
    const fillBtn = document.querySelector(".match-card .btn-primary-mini");
    expect(fillBtn).toBeTruthy();
    fillBtn.click();
    await flush(2);
    const gets = sentMessages.filter((m) => m.action === "vault.get");
    const last = gets[gets.length - 1].payload;
    expect(last).toEqual({ id: "a1", url: "", vault_slug: "demo" });
  });

  it("clearing the query restores the site-match view", async () => {
    sentMessages.length = 0;
    typeQuery("");
    await flush();
    expect(sentMessages.filter((m) => m.action === "bridge.search")).toHaveLength(0);
    expect(document.body.textContent).toContain("No logins for this site");
  });
});
