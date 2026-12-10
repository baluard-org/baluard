// Interaction tests for the welcome screen paths, back navigation, and
// grouped settings + collapsible Advanced section in popup.jsx.

import { describe, it, expect, beforeAll } from "vitest";

const store = new Map(
  Object.entries({
    settings: {
      inlineAutofill: true,
      copyTotp: true,
      enablePasskeys: true,
      defaultPasswordManager: true,
      backendMode: "native",
    },
  })
);

globalThis.chrome = {
  runtime: {
    getURL: (p) => `chrome-extension://test/${p}`,
    getManifest: () => ({ version: "0.15.1-test" }),
    sendMessage: (msg, cb) => {
      if (msg && msg.action === "standalone.remembered") {
        cb({ ok: true, payload: JSON.stringify({ rememberedVaults: [], activeRememberedId: "" }) });
        return;
      }
      if (msg && msg.action === "standalone.access_status") {
        cb({ ok: true, payload: JSON.stringify({ status: "none" }) });
        return;
      }
      if (msg && msg.action === "passkey.diagnostics") {
        cb({
          ok: true,
          payload: {
            enabled: true,
            worldUnsupported: false,
            registered: [{ id: "baluard-passkey-page", world: "MAIN" }],
            pkTrail: [],
            versions: { extension: "0.15.1-test", nmh: "0.15.1", proto: 2 },
          },
        });
        return;
      }
      if (msg && msg.action === "bridge.match") {
        const mode = store.get("settings")?.backendMode;
        if (mode === "standalone") {
          cb({ ok: false, error: "locked", code: "locked" });
        } else {
          cb({ ok: false, error: "not paired", code: "not-paired" });
        }
        return;
      }
      cb({ ok: true, payload: "{}" });
    },
    onMessage: { addListener: () => {} },
  },
  storage: {
    local: {
      get: (keys, cb) => {
        const out = {};
        for (const k of [].concat(keys)) if (store.has(k)) out[k] = store.get(k);
        if (typeof cb !== "function") return Promise.resolve(out);
        cb(out);
      },
      set: (obj, cb) => {
        for (const [k, v] of Object.entries(obj)) store.set(k, v);
        cb && cb();
      },
    },
    session: { get: async () => ({}) },
  },
  tabs: {
    query: (_q, cb) => {
      const res = [{ id: 1, url: "https://example.com/login" }];
      if (typeof cb === "function") cb(res);
      return Promise.resolve(res);
    },
  },
  scripting: {
    registerContentScripts: async () => {},
  },
};

await import("../src/popup.jsx");

async function flush(ms = 10) {
  await new Promise((r) => setTimeout(r, ms));
}

describe("popup welcome paths and settings structure", () => {
  beforeAll(async () => {
    await flush(20);
  });

  it("shows the two plain-language setup paths on first run", () => {
    const cards = [...document.querySelectorAll(".choice-card")];
    expect(cards.length).toBe(2);
    expect(cards[0].textContent).toContain("Use with the Baluard app");
    expect(cards[0].textContent).toContain("Recommended");
    expect(cards[1].textContent).toContain("Use on a borrowed computer");
    expect(document.querySelector(".welcome-footer-link")?.textContent).toContain(
      "Download Baluard"
    );
  });

  it("navigates to app pairing and back to welcome", async () => {
    document.querySelectorAll(".choice-card")[0].click();
    await flush();

    expect(document.getElementById("pair-code-input")).toBeTruthy();
    document.querySelector(".back-link")?.click();
    await flush();

    expect(document.querySelectorAll(".choice-card").length).toBe(2);
  });

  it("navigates to standalone setup with provider hints and back to welcome", async () => {
    document.querySelectorAll(".choice-card")[1].click();
    await flush(50);

    const providers = [...document.querySelectorAll(".sa-provider-option")];
    expect(providers.length).toBe(4);
    expect(providers[0].textContent).toContain("Recommended");
    const bitbucketOption = providers.find((el) => el.textContent.includes("Bitbucket"));
    expect(bitbucketOption).toBeTruthy();
    expect(bitbucketOption.textContent).toContain("email:token");
    const advDetails = document.querySelector(".sa-advanced-details");
    expect(advDetails).toBeTruthy();
    expect(advDetails.open).toBe(false);

    const backBtn = [...document.querySelectorAll("button")].find(
      (b) => b.textContent.trim() === "Back"
    );
    backBtn?.click();
    await flush();

    expect(document.querySelectorAll(".choice-card").length).toBe(2);
  });

  it("groups everyday settings and keeps Advanced collapsed until opened", async () => {
    document.querySelector('[aria-label="Settings"]')?.click();
    await flush();

    // Settings now opens on the General tab; Connection and the phone
    // pairing surface live behind the Sync tab.
    const tabNames = [...document.querySelectorAll(".settings-tab")].map((el) =>
      el.textContent.trim()
    );
    expect(tabNames).toEqual(["General", "Sync"]);

    const generalTitles = [...document.querySelectorAll(".settings-section-title")].map(
      (el) => el.textContent.trim()
    );
    expect(generalTitles).toEqual(["Autofill and passkeys", "Security"]);

    const advPanel = document.querySelector(".advanced-panel");
    expect(advPanel).toBeTruthy();
    expect(advPanel.open).toBe(false);

    advPanel.open = true;
    await flush();

    const showWelcomeBtn = [...advPanel.querySelectorAll("button")].find(
      (b) => b.textContent.trim() === "Show welcome guide"
    );
    expect(showWelcomeBtn).toBeTruthy();
    showWelcomeBtn.click();
    await flush();

    expect(document.querySelectorAll(".choice-card").length).toBe(2);
  });

  it("Sync tab groups the connection backend and the phone pairing surface", async () => {
    document.querySelector('[aria-label="Settings"]')?.click();
    await flush();

    [...document.querySelectorAll(".settings-tab")]
      .find((el) => el.textContent.trim() === "Sync")
      .click();
    await flush();

    const sectionTitles = [...document.querySelectorAll(".settings-section-title")].map(
      (el) => el.textContent.trim()
    );
    expect(sectionTitles).toEqual(["Connection", "Phone"]);

    const pairBtn = [...document.querySelectorAll("button")].find(
      (b) => b.textContent.trim() === "Pair a phone"
    );
    expect(pairBtn).toBeTruthy();
  });
});
