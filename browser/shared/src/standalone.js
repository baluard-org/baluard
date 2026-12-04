// Standalone Git mode session manager (ADR 0118).
// Ephemeral memory-only by default: no secrets or plaintext entries in
// chrome.storage.local or IndexedDB.

import { fetchVaultBundle } from "./git-provider.js";
import { loadWasmCore } from "./wasm-core.js";

const SESSION_KEY = "standaloneSession";
const IDLE_LOCK_MS = 15 * 60 * 1000;

const READ_ONLY_ACTIONS = new Set([
  "vault.add",
  "vault.update",
  "passkey.create",
  "passkey.list",
  "passkey.assert",
  "generator.history_add",
  "generator.history_clear",
]);

function makeErr(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

function bytesToBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function createStandaloneManager({
  loadWasm = loadWasmCore,
  fetchBundle = fetchVaultBundle,
  nowSecs = () => Math.floor(Date.now() / 1000),
  nowMs = () => Date.now(),
  idleLockMs = IDLE_LOCK_MS,
} = {}) {
  let wasm = null;
  let unlocked = false;
  let slug = "";
  let repo = "";
  let provider = "";
  let branch = "main";
  let baseUrl = "";
  let token = "";
  let cipherCount = 0;
  let skippedCount = 0;
  let idleTimer = null;
  let lastActiveAt = 0;
  let lastPersistedActiveAt = 0;
  let keepSessionActive = false;
  let generation = 0;
  let restorePromise = null;

  function resetIdleTimer() {
    if (idleTimer) clearTimeout(idleTimer);
    if (!unlocked) return;
    const now = nowMs();
    lastActiveAt = now;
    if (keepSessionActive && now - lastPersistedActiveAt >= 30_000) {
      lastPersistedActiveAt = now;
      if (typeof chrome !== "undefined" && chrome.storage?.session) {
        chrome.storage.session.get([SESSION_KEY], (res) => {
          const cur = res?.[SESSION_KEY];
          if (cur && unlocked) {
            chrome.storage.session.set({ [SESSION_KEY]: { ...cur, lastActiveAt: now } });
          }
        });
      }
    }
    idleTimer = setTimeout(() => {
      lockAndWipe().catch(() => {});
    }, idleLockMs);
  }

  async function ensureWasm() {
    if (!wasm) {
      wasm = await loadWasm();
    }
    return wasm;
  }

  async function saveSessionIfAllowed(keepInSession, data) {
    if (!keepInSession || typeof chrome === "undefined" || !chrome.storage?.session) return;
    const now = nowMs();
    lastPersistedActiveAt = now;
    await new Promise((resolve) => {
      chrome.storage.session.set({ [SESSION_KEY]: { ...data, lastActiveAt: now } }, () => resolve());
    });
  }

  async function clearSessionStorage() {
    if (typeof chrome === "undefined" || !chrome.storage?.session) return;
    await new Promise((resolve) => {
      chrome.storage.session.remove([SESSION_KEY], () => resolve());
    });
  }

  async function lockAndWipe() {
    generation += 1;
    if (idleTimer) {
      clearTimeout(idleTimer);
      idleTimer = null;
    }
    const core = wasm;
    wasm = null;
    unlocked = false;
    slug = "";
    repo = "";
    provider = "";
    branch = "main";
    baseUrl = "";
    token = "";
    cipherCount = 0;
    skippedCount = 0;
    lastActiveAt = 0;
    lastPersistedActiveAt = 0;
    keepSessionActive = false;
    await clearSessionStorage();
    if (core) {
      core.wipe();
    }
    return { wiped: true };
  }

  async function unlockFromParams(params) {
    const {
      provider: prov,
      repo: repoName,
      branch: br = "main",
      baseUrl: customBase = "",
      token: tok = "",
      phrase,
      masterPassword = "",
      keepInSession = false,
    } = params || {};

    if (!prov || !repoName || !phrase) {
      throw makeErr("Provider, repository, and 24-word recovery phrase are required.", "invalid-config");
    }

    const myGen = ++generation;
    const bundle = await fetchBundle({
      provider: prov,
      repo: repoName,
      branch: br,
      baseUrl: customBase,
      token: tok,
    });
    if (generation !== myGen) {
      throw makeErr("Unlock cancelled by lock.", "locked");
    }

    const core = await ensureWasm();
    if (generation !== myGen) {
      try { core.wipe(); } catch {}
      if (wasm === core) wasm = null;
      throw makeErr("Unlock cancelled by lock.", "locked");
    }

    let loaded;
    try {
      core.call("unlock", {
        vault_id: bundle.vaultId,
        slug: bundle.slug,
        epoch: bundle.epoch,
        phrase,
        recovery_kit_json: bundle.recoveryKitJson || null,
        recovery_json: bundle.recoveryJson || null,
        rk_canary_b64: bundle.rkCanary ? bytesToBase64(bundle.rkCanary) : null,
        master_password: masterPassword || null,
        kdf_params_json: bundle.kdfParamsJson || null,
        kek_canary_b64: bundle.kekCanary ? bytesToBase64(bundle.kekCanary) : null,
      });

      loaded = core.call("load_ciphers", {
        items: (bundle.ciphers || [])
          .filter((c) => c && c.bytes)
          .map((c) => ({ id: c.id, envelope_b64: bytesToBase64(c.bytes) })),
      });
    } catch (err) {
      try { core.wipe(); } catch {}
      if (wasm === core) wasm = null;
      throw err;
    }

    if (generation !== myGen) {
      try { core.wipe(); } catch {}
      if (wasm === core) wasm = null;
      throw makeErr("Unlock cancelled by lock.", "locked");
    }

    unlocked = true;
    slug = bundle.slug || "standalone";
    repo = repoName;
    provider = prov;
    branch = br;
    baseUrl = customBase;
    token = tok;
    cipherCount = loaded.loaded || 0;
    skippedCount = (loaded.skipped || 0) + (bundle.skippedCollections || 0);
    keepSessionActive = Boolean(keepInSession);
    resetIdleTimer();

    await saveSessionIfAllowed(keepInSession, {
      provider: prov,
      repo: repoName,
      branch: br,
      baseUrl: customBase,
      token: tok,
      phrase,
      masterPassword,
    });

    return {
      unlocked: true,
      slug,
      loaded: cipherCount,
      skipped: skippedCount,
      readOnly: true,
    };
  }

  async function tryRestoreFromSession() {
    if (unlocked) {
      if (lastActiveAt && nowMs() - lastActiveAt > idleLockMs) {
        await lockAndWipe().catch(() => {});
        return false;
      }
      return true;
    }
    if (restorePromise) return restorePromise;
    restorePromise = (async () => {
      if (typeof chrome === "undefined" || !chrome.storage?.session) return false;
      const saved = await new Promise((resolve) => {
        chrome.storage.session.get([SESSION_KEY], (res) => resolve(res?.[SESSION_KEY] || null));
      });
      if (!saved || !saved.phrase) return false;
      if (saved.lastActiveAt && nowMs() - saved.lastActiveAt > idleLockMs) {
        await clearSessionStorage();
        return false;
      }
      try {
        await unlockFromParams({ ...saved, keepInSession: true });
        return true;
      } catch {
        return false;
      }
    })();
    try {
      return await restorePromise;
    } finally {
      restorePromise = null;
    }
  }

  function status() {
    return {
      unlocked,
      readOnly: true,
      slug,
      repo,
      provider,
      branch,
      count: cipherCount,
      skipped: skippedCount,
    };
  }

  async function handleAction(action, payloadObj = {}) {
    if (action === "ping") {
      return {
        payload: JSON.stringify({
          nmh_version: "0.14.3",
          proto_version: 1,
          mode: "standalone",
          readOnly: true,
        }),
      };
    }
    if (action === "standalone.status") {
      await tryRestoreFromSession();
      return { payload: JSON.stringify(status()) };
    }
    if (action === "standalone.unlock") {
      const res = await unlockFromParams(payloadObj);
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.lock") {
      const res = await lockAndWipe();
      return { payload: JSON.stringify(res) };
    }
    if (READ_ONLY_ACTIONS.has(action)) {
      throw makeErr("Standalone Git mode is read-only.", "read-only");
    }

    if (!unlocked) {
      await tryRestoreFromSession();
    } else if (lastActiveAt && nowMs() - lastActiveAt > idleLockMs) {
      await lockAndWipe().catch(() => {});
      throw makeErr("Session locked due to inactivity.", "locked");
    }
    if (!unlocked || !wasm) {
      throw makeErr("Vault is locked. Unlock in standalone mode.", "locked");
    }
    resetIdleTimer();

    if (action === "bridge.match") {
      const data = wasm.call("match_url", { url: payloadObj.url || "" });
      return { payload: JSON.stringify({ ...data, readOnly: true }) };
    }
    if (action === "vault.search") {
      const data = wasm.call("search", { query: payloadObj.query || "" });
      return { payload: JSON.stringify({ matches: data.ciphers || [], ...data, readOnly: true }) };
    }
    if (action === "vault.get") {
      const data = wasm.call("get_cipher", { id: payloadObj.id || "" });
      return { payload: JSON.stringify(data) };
    }
    if (action === "cipher.totp_code") {
      const data = wasm.call("totp_code", {
        id: payloadObj.id || "",
        now_secs: nowSecs(),
      });
      return { payload: JSON.stringify(data) };
    }
    if (action === "vaults.list") {
      return {
        payload: JSON.stringify({
          vaults: [{ slug, display_name: slug, presence: "unlocked", readOnly: true }],
        }),
      };
    }
    if (action === "sync.autosync_status") {
      return {
        payload: JSON.stringify({ state: "standalone", readOnly: true }),
      };
    }

    throw makeErr(`Action not available in standalone mode: ${action}`, "read-only");
  }

  return {
    handleAction,
    lockAndWipe,
    status,
  };
}
