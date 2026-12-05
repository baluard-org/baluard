// Standalone Git mode session manager (ADR 0118).
// Ephemeral memory-only by default: no secrets or plaintext entries in
// chrome.storage.local or IndexedDB.

import {
  fetchVaultBundle,
  listVaultRepos,
  pollDeviceFlow,
  pollGitHubAccessResponse,
  postGitHubMsgBusEntry,
  refreshOAuthToken,
  startDeviceFlow,
} from "./git-provider.js";
import { loadWasmCore } from "./wasm-core.js";

const SESSION_KEY = "standaloneSession";
const DEVICE_SESSION_KEY = "standaloneDeviceSession";
const REMEMBERED_LIST_KEY = "standaloneRememberedVaults";
const REPOS_CACHE_KEY = "standaloneReposCache";
const REPOS_CACHE_TTL_MS = 5 * 60 * 1000;
const IDLE_LOCK_MS = 15 * 60 * 1000;

function makeRememberedId(provider, repo, baseUrl = "") {
  const p = String(provider || "").trim().toLowerCase();
  const r = String(repo || "").trim().toLowerCase();
  const b = String(baseUrl || "").trim().replace(/\/+$/, "").toLowerCase();
  return `${p}|${r}|${b}`;
}

function toPublicMeta(rem) {
  return {
    id: rem.id || makeRememberedId(rem.provider, rem.repo, rem.baseUrl),
    provider: rem.provider,
    repo: rem.repo,
    branch: rem.branch || "main",
    baseUrl: rem.baseUrl || "",
    slug: rem.slug || rem.repo,
  };
}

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
  startDevice = startDeviceFlow,
  pollDevice = pollDeviceFlow,
  refreshTokenFn = refreshOAuthToken,
  listRepos = listVaultRepos,
  nowSecs = () => Math.floor(Date.now() / 1000),
  nowMs = () => Date.now(),
  idleLockMs = IDLE_LOCK_MS,
} = {}) {
  let wasm = null;
  let unlocked = false;
  let unlocking = false;
  let unlockError = "";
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
  let storageQueue = Promise.resolve();
  let devicePollTimer = null;
  let deviceState = null;
  let reposCache = null;
  const inflightRepos = new Map();
  const inflightRemembered = new Map();

  function enqueueStorage(fn) {
    const next = storageQueue.then(fn, fn);
    storageQueue = next.catch(() => {});
    return next;
  }

  function storageSet(area, obj) {
    return new Promise((resolve, reject) => {
      area.set(obj, () => {
        const err = typeof chrome !== "undefined" ? chrome.runtime?.lastError : null;
        if (err) reject(makeErr(err.message || "Storage write failed.", "storage-error"));
        else resolve();
      });
    });
  }

  function storageRemove(area, keys) {
    return new Promise((resolve, reject) => {
      area.remove(keys, () => {
        const err = typeof chrome !== "undefined" ? chrome.runtime?.lastError : null;
        if (err) reject(makeErr(err.message || "Storage remove failed.", "storage-error"));
        else resolve();
      });
    });
  }

  async function saveDeviceSession(state) {
    deviceState = state;
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await storageSet(chrome.storage.session, { [DEVICE_SESSION_KEY]: state }).catch(() => {});
    }
  }

  async function loadDeviceSession() {
    if (deviceState) return deviceState;
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      deviceState = await new Promise((resolve) => {
        chrome.storage.session.get([DEVICE_SESSION_KEY], (res) => resolve(res?.[DEVICE_SESSION_KEY] || null));
      });
    }
    return deviceState;
  }

  async function makeReposCacheKey({ provider = "", baseUrl = "", authType = "", token = "" }) {
    const raw = [
      String(provider || "").trim().toLowerCase(),
      String(baseUrl || "").trim().replace(/\/+$/, "").toLowerCase(),
      String(authType || "").trim().toLowerCase(),
      String(token || ""),
    ].join("|");
    if (typeof crypto !== "undefined" && crypto.subtle?.digest) {
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(raw));
      return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    }
    return raw;
  }

  async function getCachedRepos(cacheKey) {
    const now = nowMs();
    if (reposCache && reposCache.key === cacheKey && now - reposCache.fetchedAt < REPOS_CACHE_TTL_MS) {
      return reposCache.repos;
    }
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      const stored = await new Promise((resolve) => {
        chrome.storage.session.get([REPOS_CACHE_KEY], (res) => resolve(res?.[REPOS_CACHE_KEY] || null));
      });
      if (stored && stored.key === cacheKey && now - stored.fetchedAt < REPOS_CACHE_TTL_MS) {
        reposCache = stored;
        return stored.repos;
      }
    }
    return null;
  }

  async function saveCachedRepos(cacheKey, repos) {
    reposCache = { key: cacheKey, repos, fetchedAt: nowMs() };
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await storageSet(chrome.storage.session, { [REPOS_CACHE_KEY]: reposCache }).catch(() => {});
    }
  }

  async function clearReposCache() {
    reposCache = null;
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await storageRemove(chrome.storage.session, [REPOS_CACHE_KEY]).catch(() => {});
    }
  }

  async function clearDeviceSession() {
    if (devicePollTimer) {
      clearTimeout(devicePollTimer);
      devicePollTimer = null;
    }
    deviceState = null;
    if (typeof chrome !== "undefined" && chrome.storage?.session) {
      await storageRemove(chrome.storage.session, [DEVICE_SESSION_KEY]).catch(() => {});
    }
    await clearReposCache();
  }

  function scheduleDevicePoll(delaySecs) {
    if (devicePollTimer) clearTimeout(devicePollTimer);
    devicePollTimer = setTimeout(async () => {
      devicePollTimer = null;
      const cur = await loadDeviceSession();
      if (!cur || cur.status !== "pending") return;
      try {
        const res = await pollDevice({
          provider: cur.provider,
          deviceCode: cur.deviceCode,
          baseUrl: cur.baseUrl,
          intervalSecs: cur.intervalSecs,
          expiresAt: cur.expiresAt,
        });
        if (res.status === "pending") {
          scheduleDevicePoll(cur.intervalSecs || 5);
          return;
        }
        if (res.status === "slow_down") {
          const nextInt = res.intervalSecs || (cur.intervalSecs || 5) + 5;
          await saveDeviceSession({ ...cur, intervalSecs: nextInt });
          scheduleDevicePoll(nextInt);
          return;
        }
        if (res.status === "authorized") {
          await saveDeviceSession({
            ...cur,
            status: "authorized",
            token: res.token,
            refreshToken: res.refreshToken || "",
          });
          return;
        }
        await saveDeviceSession({
          ...cur,
          status: res.status || "expired",
          error: res.error || "Sign-in code expired. Try again.",
        });
      } catch (err) {
        await saveDeviceSession({
          ...cur,
          status: "error",
          error: err?.message || "Sign-in failed.",
        });
      }
    }, Math.max(1, Number(delaySecs) || 5) * 1000);
  }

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

  async function saveSessionIfAllowed() {
    // C1: Never persist masterPassword or recovery phrase in chrome.storage.session.
  }

  async function clearSessionStorage() {
    if (typeof chrome === "undefined" || !chrome.storage?.session) return;
    await storageRemove(chrome.storage.session, [SESSION_KEY]).catch(() => {});
  }

  async function getRememberedState() {
    if (typeof chrome === "undefined" || !chrome.storage?.local) {
      return { vaults: [], activeId: "" };
    }
    return new Promise((resolve) => {
      chrome.storage.local.get([REMEMBERED_LIST_KEY], (res) => {
        const listState = res?.[REMEMBERED_LIST_KEY];
        if (listState && Array.isArray(listState.vaults)) {
          const valid = listState.vaults
            .filter((v) => v && v.repo && v.nonceB64 && v.ctB64 && v.localSaltB64)
            .map((v) => ({ ...v, id: v.id || makeRememberedId(v.provider, v.repo, v.baseUrl) }));
          const activeId = valid.some((v) => v.id === listState.activeId)
            ? listState.activeId
            : valid[0]?.id || "";
          resolve({ vaults: valid, activeId });
          return;
        }
        resolve({ vaults: [], activeId: "" });
      });
    });
  }

  async function getRememberedVault(vaultId = "") {
    const state = await getRememberedState();
    if (!state.vaults.length) return null;
    if (vaultId) {
      const normalized = state.vaults.find((v) => v.id === vaultId);
      return normalized || null;
    }
    return state.vaults.find((v) => v.id === state.activeId) || state.vaults[0];
  }

  function saveRememberedVault(data) {
    if (typeof chrome === "undefined" || !chrome.storage?.local) return Promise.resolve();
    return enqueueStorage(async () => {
      const id = data.id || makeRememberedId(data.provider, data.repo, data.baseUrl);
      const entry = { ...data, id };
      const cur = await getRememberedState();
      const nextVaults = cur.vaults.filter((v) => v.id !== id);
      nextVaults.push(entry);
      await storageSet(chrome.storage.local, {
        [REMEMBERED_LIST_KEY]: { vaults: nextVaults, activeId: id },
      });
    });
  }

  function setActiveRememberedId(id) {
    if (!id || typeof chrome === "undefined" || !chrome.storage?.local) return Promise.resolve();
    return enqueueStorage(async () => {
      const cur = await getRememberedState();
      if (!cur.vaults.some((v) => v.id === id)) return;
      await storageSet(chrome.storage.local, {
        [REMEMBERED_LIST_KEY]: { vaults: cur.vaults, activeId: id },
      });
    });
  }

  function clearRememberedVault(vaultId = "") {
    if (typeof chrome === "undefined" || !chrome.storage?.local) return Promise.resolve();
    return enqueueStorage(async () => {
      const cur = await getRememberedState();
      const targetId = vaultId || cur.activeId || cur.vaults[0]?.id || "";
      const remaining = targetId ? cur.vaults.filter((v) => v.id !== targetId) : [];
      if (remaining.length === 0) {
        await storageRemove(chrome.storage.local, [REMEMBERED_LIST_KEY]);
        return;
      }
      const nextActive = remaining.some((v) => v.id === cur.activeId) ? cur.activeId : remaining[0].id;
      await storageSet(chrome.storage.local, {
        [REMEMBERED_LIST_KEY]: { vaults: remaining, activeId: nextActive },
      });
    });
  }

  async function getRememberedPublicMeta() {
    const state = await getRememberedState();
    const active = state.vaults.find((v) => v.id === state.activeId) || state.vaults[0] || null;
    return {
      remembered: active ? toPublicMeta(active) : null,
      rememberedVaults: state.vaults.map(toPublicMeta),
      activeRememberedId: state.activeId,
    };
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
    unlocking = false;
    unlockError = "";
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
    pendingAccess = null;
    await clearSessionStorage();
    if (core) {
      core.wipe();
    }
    return { wiped: true };
  }

  const ACCESS_TTL_MS = 5 * 60 * 1000;
  let pendingAccess = null;
  let accessPollTimer = null;
  let accessExpiryTimer = null;
  let accessPollInFlight = null;
  let lastAccessOutcome = null;

  function clearAccessTimers() {
    if (accessPollTimer) {
      clearTimeout(accessPollTimer);
      accessPollTimer = null;
    }
    if (accessExpiryTimer) {
      clearTimeout(accessExpiryTimer);
      accessExpiryTimer = null;
    }
  }

  function scheduleAccessPoll() {
    if (accessPollTimer) clearTimeout(accessPollTimer);
    if (!pendingAccess) return;
    accessPollTimer = setTimeout(async () => {
      accessPollTimer = null;
      if (!pendingAccess) return;
      try {
        await pollAccessGrant();
      } catch (err) {
        lastAccessOutcome = { status: "error", error: err?.message || "Approval poll failed." };
        clearAccessTimers();
        pendingAccess = null;
        try { wasm?.call("cancel_access_request", {}); } catch {}
        return;
      }
      if (pendingAccess) {
        scheduleAccessPoll();
      }
    }, 3500);
  }

  async function requestAccessFromParams(params) {
    const {
      provider: prov,
      repo: repoName,
      branch: br = "main",
      baseUrl: customBase = "",
      token: tok = "",
      authType = "",
      masterPassword = "",
      keepInSession = false,
    } = params || {};

    if (prov !== "github") {
      throw makeErr(
        "Approval request is supported for GitHub vaults only in this version.",
        "unsupported"
      );
    }
    if (!repoName || !tok || !masterPassword) {
      throw makeErr(
        "GitHub repository, sign-in token, and master password are required.",
        "invalid-config"
      );
    }

    clearAccessTimers();
    lastAccessOutcome = null;
    const myGen = ++generation;
    unlocking = true;
    unlockError = "";
    try {
      const bundle = await fetchBundle({
        provider: prov,
        repo: repoName,
        branch: br,
        baseUrl: customBase,
        token: tok,
      });
      if (!bundle.kdfParamsJson || !bundle.kekCanary) {
        throw makeErr("Vault is missing master password parameters.", "invalid-vault");
      }
      if (generation !== myGen) {
        throw makeErr("Unlock cancelled by lock.", "locked");
      }
      const core = await ensureWasm();
      if (generation !== myGen) {
        try { core.wipe(); } catch {}
        if (wasm === core) wasm = null;
        throw makeErr("Unlock cancelled by lock.", "locked");
      }
      const at = Math.floor(Date.now() / 1000);
      const started = core.call("begin_access_request", {
        vault_id: bundle.vaultId,
        epoch: bundle.epoch,
        at,
        master_password: masterPassword,
        kdf_params_json: bundle.kdfParamsJson,
        kek_canary_b64: bytesToBase64(bundle.kekCanary),
      });

      await postGitHubMsgBusEntry({
        repo: repoName,
        branch: br,
        token: tok,
        baseUrl: customBase,
        authType,
        entryPath: started.path,
        entryJson: started.envelope_json,
        fetchFn,
      });

      pendingAccess = {
        myGen,
        bundle,
        reqId: started.req_id,
        code: started.code,
        provider: prov,
        repo: repoName,
        branch: br,
        baseUrl: customBase,
        token: tok,
        authType,
        keepInSession,
        expiresAt: nowMs() + ACCESS_TTL_MS,
        seenShas: new Set(),
      };
      accessExpiryTimer = setTimeout(() => {
        void cancelAccessRequest("expired");
      }, ACCESS_TTL_MS);
      scheduleAccessPoll();
      unlocking = false;
      return {
        reqId: started.req_id,
        code: started.code,
        vaultId: bundle.vaultId,
        expiresAt: pendingAccess.expiresAt,
      };
    } catch (err) {
      unlocking = false;
      clearAccessTimers();
      pendingAccess = null;
      try { wasm?.call("cancel_access_request", {}); } catch {}
      unlockError = err?.message || "Failed to send access request.";
      throw err;
    }
  }

  async function pollAccessGrant() {
    if (accessPollInFlight) {
      return accessPollInFlight;
    }
    accessPollInFlight = (async () => {
      const req = pendingAccess;
      if (!req) {
        if (lastAccessOutcome) return lastAccessOutcome;
        return unlocked ? { status: "unlocked", slug, cipherCount, skippedCount, tokenDiscarded: true } : { status: "none" };
      }
      if (generation !== req.myGen) {
        clearAccessTimers();
        pendingAccess = null;
        return { status: "cancelled" };
      }
      if (nowMs() >= req.expiresAt) {
        return cancelAccessRequest("expired");
      }
      const resp = await pollGitHubAccessResponse({
        repo: req.repo,
        token: req.token,
        baseUrl: req.baseUrl,
        authType: req.authType,
        reqId: req.reqId,
        seenShas: req.seenShas,
        fetchFn,
      });
      if (!resp) {
        return {
          status: "pending",
          code: req.code,
          expiresAt: req.expiresAt,
          remainingSecs: Math.max(0, Math.ceil((req.expiresAt - nowMs()) / 1000)),
        };
      }
      if (resp.status === "granted") {
        const core = await ensureWasm();
        try {
          core.call("complete_access_grant", {
            vault_id: req.bundle.vaultId,
            slug: req.bundle.slug,
            epoch: req.bundle.epoch,
            req_id: req.reqId,
            enc_b64: resp.enc,
            rk_canary_b64: req.bundle.rkCanary ? bytesToBase64(req.bundle.rkCanary) : null,
          });
        } catch {
          return {
            status: "pending",
            code: req.code,
            expiresAt: req.expiresAt,
            remainingSecs: Math.max(0, Math.ceil((req.expiresAt - nowMs()) / 1000)),
          };
        }

      const loaded = core.call("load_ciphers", {
        items: (req.bundle.ciphers || [])
          .filter((c) => c && c.bytes)
          .map((c) => ({ id: c.id, envelope_b64: bytesToBase64(c.bytes) })),
      });

      unlocked = true;
      unlockError = "";
      slug = req.bundle.slug || "standalone";
      provider = req.provider;
      repo = req.repo;
      branch = req.branch;
      baseUrl = req.baseUrl;
      // ADR 0119: discard the Git token on unlock (no manual refresh in this mode).
      token = "";
      refreshToken = "";
      cipherCount = loaded?.loaded ?? 0;
      skippedCount = (loaded?.skipped ?? 0) + (req.bundle.skippedCollections || 0);
        keepSessionActive = Boolean(req.keepInSession);
        clearAccessTimers();
        pendingAccess = null;
        await clearSessionStorage();
        touchActivity();

        const outcome = {
          status: "unlocked",
          unlocked: true,
          slug,
          cipherCount,
          skippedCount,
          tokenDiscarded: true,
        };
        lastAccessOutcome = outcome;
        return outcome;
      }
      return {
        status: "pending",
        code: req.code,
        expiresAt: req.expiresAt,
        remainingSecs: Math.max(0, Math.ceil((req.expiresAt - nowMs()) / 1000)),
      };
    })();
    try {
      return await accessPollInFlight;
    } finally {
      accessPollInFlight = null;
    }
  }

  function getAccessStatus() {
    if (pendingAccess) {
      if (nowMs() >= pendingAccess.expiresAt) {
        void cancelAccessRequest("expired");
        return { status: "expired" };
      }
      return {
        status: "pending",
        code: pendingAccess.code,
        expiresAt: pendingAccess.expiresAt,
        remainingSecs: Math.max(0, Math.ceil((pendingAccess.expiresAt - nowMs()) / 1000)),
      };
    }
    if (lastAccessOutcome) return lastAccessOutcome;
    if (unlocked) {
      return { status: "unlocked", unlocked: true, slug, cipherCount, skippedCount, tokenDiscarded: true };
    }
    return { status: "none" };
  }

  async function cancelAccessRequest(reason = "cancelled") {
    clearAccessTimers();
    pendingAccess = null;
    unlocking = false;
    lastAccessOutcome = reason === "expired" ? { status: "expired" } : { status: "cancelled" };
    try { wasm?.call("cancel_access_request", {}); } catch {}
    return { cancelled: true, status: lastAccessOutcome.status };
  }

  async function unlockFromParams(params) {
    const {
      provider: prov,
      repo: repoName,
      branch: br = "main",
      baseUrl: customBase = "",
      token: tok = "",
      refreshToken = "",
      phrase,
      masterPassword = "",
      keepInSession = false,
      rememberVault = false,
    } = params || {};

    if (!prov || !repoName || !phrase || !masterPassword) {
      throw makeErr(
        "Provider, repository, 24-word recovery phrase, and master password are required.",
        "invalid-config"
      );
    }

    const myGen = ++generation;
    unlocking = true;
    unlockError = "";
    try {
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

      if (rememberVault) {
        if (!bundle.kdfParamsJson || !bundle.kekCanary) {
          throw makeErr("Vault is missing master password parameters.", "invalid-vault");
        }
        const sealed = core.call("seal_local_vault", {
          master_password: masterPassword,
          kdf_params_json: bundle.kdfParamsJson,
          provider: prov,
          repo: repoName,
          base_url: customBase,
          branch: br,
          vault_id: bundle.vaultId,
          provider_token: tok,
          refresh_token: refreshToken,
        });
        await saveRememberedVault({
          provider: prov,
          repo: repoName,
          branch: br,
          baseUrl: customBase,
          vaultId: bundle.vaultId,
          slug: bundle.slug || "standalone",
          kdfParamsJson: bundle.kdfParamsJson,
          localSaltB64: sealed.local_salt_b64,
          nonceB64: sealed.nonce_b64,
          ctB64: sealed.ct_b64,
        });
      }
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

    await clearDeviceSession();

    return {
      unlocked: true,
      slug,
      loaded: cipherCount,
      skipped: skippedCount,
      readOnly: true,
    };
    } catch (err) {
      unlockError = err?.message || "Unlock failed.";
      throw err;
    } finally {
      unlocking = false;
    }
  }

  async function unlockRemembered(params) {
    const { vaultId = "", masterPassword = "", keepInSession = false } = params || {};
    if (!masterPassword) {
      throw makeErr("Enter your master password.", "invalid-config");
    }
    const rem = await getRememberedVault(vaultId);
    if (!rem || !rem.nonceB64 || !rem.ctB64 || !rem.localSaltB64) {
      throw makeErr("No remembered vault found.", "invalid-config");
    }
    if (inflightRemembered.has(rem.id)) {
      return inflightRemembered.get(rem.id);
    }

    const work = (async () => {
    const myGen = ++generation;
    unlocking = true;
    unlockError = "";
    try {
    const core = await ensureWasm();
    if (generation !== myGen) {
      try { core.wipe(); } catch {}
      if (wasm === core) wasm = null;
      throw makeErr("Unlock cancelled by lock.", "locked");
    }

    let loaded;
    let bundle;
    let activeToken = "";
    let activeRefresh = "";
    try {
      const opened = core.call("open_local_vault", {
        vault_id: rem.vaultId,
        slug: rem.slug,
        provider: rem.provider,
        repo: rem.repo,
        base_url: rem.baseUrl || "",
        branch: rem.branch || "main",
        local_salt_b64: rem.localSaltB64,
        master_password: masterPassword,
        kdf_params_json: rem.kdfParamsJson,
        nonce_b64: rem.nonceB64,
        ct_b64: rem.ctB64,
      });
      activeToken = opened.provider_token || "";
      activeRefresh = opened.refresh_token || "";

      try {
        bundle = await fetchBundle({
          provider: rem.provider,
          repo: rem.repo,
          branch: rem.branch || "main",
          baseUrl: rem.baseUrl || "",
          token: activeToken,
        });
      } catch (err) {
        if (err?.code === "auth-failed" && err?.status === 401 && rem.provider === "gitlab" && activeRefresh) {
          const refreshed = await refreshTokenFn({
            provider: "gitlab",
            refreshToken: activeRefresh,
            baseUrl: rem.baseUrl || "",
          });
          activeToken = refreshed.token;
          activeRefresh = refreshed.refreshToken;
          // H3: Persist rotated refresh token BEFORE fetching bundle so a network
          // error never strands the user with an already-revoked refresh token.
          const resealed = core.call("seal_local_vault", {
            master_password: masterPassword,
            kdf_params_json: rem.kdfParamsJson,
            provider: rem.provider,
            repo: rem.repo,
            base_url: rem.baseUrl || "",
            branch: rem.branch || "main",
            vault_id: rem.vaultId,
            provider_token: activeToken,
            refresh_token: activeRefresh,
          });
          await saveRememberedVault({
            ...rem,
            localSaltB64: resealed.local_salt_b64,
            nonceB64: resealed.nonce_b64,
            ctB64: resealed.ct_b64,
          });
          bundle = await fetchBundle({
            provider: rem.provider,
            repo: rem.repo,
            branch: rem.branch || "main",
            baseUrl: rem.baseUrl || "",
            token: activeToken,
          });
        } else {
          throw err;
        }
      }

      if (generation !== myGen) {
        throw makeErr("Unlock cancelled by lock.", "locked");
      }
      if (!bundle.kekCanary || !bundle.rkCanary) {
        throw makeErr("Vault is missing verification canaries.", "invalid-vault");
      }

      core.call("verify_unlocked_bundle", {
        vault_id: bundle.vaultId,
        slug: bundle.slug,
        epoch: bundle.epoch,
        rk_canary_b64: bytesToBase64(bundle.rkCanary),
        master_password: masterPassword,
        kdf_params_json: bundle.kdfParamsJson || rem.kdfParamsJson,
        kek_canary_b64: bytesToBase64(bundle.kekCanary),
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
    slug = rem.slug || "standalone";
    repo = rem.repo;
    provider = rem.provider;
    branch = rem.branch || "main";
    baseUrl = rem.baseUrl || "";
    token = activeToken;
    cipherCount = loaded.loaded || 0;
    skippedCount = (loaded.skipped || 0) + (bundle.skippedCollections || 0);
    keepSessionActive = Boolean(keepInSession);
    resetIdleTimer();

    await setActiveRememberedId(rem.id);

    return {
      unlocked: true,
      slug,
      loaded: cipherCount,
      skipped: skippedCount,
      readOnly: true,
    };
    } catch (err) {
      unlockError = err?.message || "Unlock failed.";
      throw err;
    } finally {
      unlocking = false;
    }
    })();
    inflightRemembered.set(rem.id, work);
    try {
      return await work;
    } finally {
      inflightRemembered.delete(rem.id);
    }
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
      if (!saved) return false;
      if (saved.lastActiveAt && nowMs() - saved.lastActiveAt > idleLockMs) {
        await clearSessionStorage();
        return false;
      }
      return false;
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
      unlocking,
      unlockError,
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
      const meta = await getRememberedPublicMeta();
      return { payload: JSON.stringify({ ...status(), ...meta }) };
    }
    if (action === "standalone.device_start") {
      await clearDeviceSession();
      const res = await startDevice(payloadObj);
      const next = {
        ...res,
        baseUrl: payloadObj.baseUrl || "",
        status: "pending",
      };
      await saveDeviceSession(next);
      scheduleDevicePoll(res.intervalSecs || 5);
      return { payload: JSON.stringify(next) };
    }
    if (action === "standalone.device_status") {
      const cur = await loadDeviceSession();
      if (cur && cur.status === "pending" && !devicePollTimer) {
        scheduleDevicePoll(1);
      }
      return { payload: JSON.stringify({ session: cur || null }) };
    }
    if (action === "standalone.device_cancel") {
      await clearDeviceSession();
      return { payload: JSON.stringify({ cancelled: true }) };
    }
    if (action === "standalone.device_poll") {
      const res = await pollDevice(payloadObj);
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.list_repos") {
      const cacheKey = await makeReposCacheKey(payloadObj);
      if (!payloadObj.forceRefresh) {
        const cached = await getCachedRepos(cacheKey);
        if (cached) {
          return { payload: JSON.stringify({ repos: cached, cached: true }) };
        }
      }
      let pending = inflightRepos.get(cacheKey);
      if (!pending) {
        pending = (async () => {
          const repos = await listRepos(payloadObj);
          await saveCachedRepos(cacheKey, repos);
          return repos;
        })().finally(() => {
          inflightRepos.delete(cacheKey);
        });
        inflightRepos.set(cacheKey, pending);
      }
      const repos = await pending;
      return { payload: JSON.stringify({ repos }) };
    }
    if (action === "standalone.unlock") {
      const res = await unlockFromParams(payloadObj);
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.request_access") {
      const res = await requestAccessFromParams(payloadObj);
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.poll_access") {
      const res = await pollAccessGrant();
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.access_status") {
      return { payload: JSON.stringify(getAccessStatus()) };
    }
    if (action === "standalone.cancel_access") {
      const res = await cancelAccessRequest();
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.unlock_remembered") {
      const res = await unlockRemembered(payloadObj);
      return { payload: JSON.stringify(res) };
    }
    if (action === "standalone.forget") {
      const targetId = payloadObj.vaultId || "";
      const curState = await getRememberedState();
      if (!targetId && curState.vaults.length > 1) {
        throw makeErr("Specify which vault to forget.", "invalid-config");
      }
      const resolvedId = targetId || curState.activeId || curState.vaults[0]?.id || "";
      const currentId = makeRememberedId(provider, repo, baseUrl);
      if (unlocked && (!resolvedId || currentId === resolvedId)) {
        await lockAndWipe();
      } else {
        await clearSessionStorage();
      }
      await clearRememberedVault(resolvedId);
      const meta = await getRememberedPublicMeta();
      return { payload: JSON.stringify({ forgotten: true, ...meta }) };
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
      const vaults = Array.isArray(data?.vaults)
        ? data.vaults.map((v) => ({ ...v, unlocked: v.unlocked ?? v.presence === "unlocked" }))
        : data?.vaults;
      return { payload: JSON.stringify({ ...data, ...(vaults ? { vaults } : {}), readOnly: true }) };
    }
    if (action === "bridge.search" || action === "vault.search") {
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
          vaults: [{ slug, display_name: slug, presence: "unlocked", unlocked: true, readOnly: true }],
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
