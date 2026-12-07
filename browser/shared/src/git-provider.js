// Read-only Git provider client for standalone browser mode (ADR 0118).
// Uses extension host_permissions to fetch encrypted vault files directly
// over provider HTTPS APIs without local software.

const DEFAULT_BASES = {
  github: "https://api.github.com",
  gitlab: "https://gitlab.com/api/v4",
  bitbucket: "https://api.bitbucket.org/2.0",
  codeberg: "https://codeberg.org/api/v1",
};

const GITHUB_CLIENT_ID = "Ov23liTCidT2TQDLP4No";

export function getGitLabClientId() {
  return typeof __BALUARD_GITLAB_CLIENT_ID__ !== "undefined" ? __BALUARD_GITLAB_CLIENT_ID__ : "";
}

export function supportsDeviceFlow(provider) {
  if (provider === "github") return true;
  if (provider === "gitlab") return Boolean(getGitLabClientId());
  return false;
}

function assertSafeUrl(raw) {
  let parsed;
  try {
    parsed = new URL(raw);
  } catch {
    throw providerError("Invalid server URL.", "invalid-config");
  }
  if (parsed.username || parsed.password) {
    throw providerError("Server URL must not include credentials.", "invalid-config");
  }
  const isLoopback =
    parsed.hostname === "localhost" ||
    parsed.hostname === "127.0.0.1" ||
    parsed.hostname === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw providerError("Server URL must use HTTPS.", "invalid-config");
  }
  return raw;
}

function normalizeAuthOrigin(provider, baseUrl) {
  const custom = (baseUrl || "").trim().replace(/\/+$/, "");
  if (custom) {
    const stripped = custom.replace(/\/api\/(v3|v4|v1)$/, "").replace(/\/api$/, "");
    return assertSafeUrl(stripped);
  }
  if (provider === "github") return "https://github.com";
  if (provider === "gitlab") return "https://gitlab.com";
  throw providerError(`Device sign-in is not available for ${provider}.`, "invalid-config");
}

function providerError(message, code, status = 0) {
  const e = new Error(message);
  e.code = code;
  if (status) e.status = status;
  return e;
}

function normalizeBase(provider, baseUrl) {
  const raw = (baseUrl || DEFAULT_BASES[provider] || "").trim().replace(/\/+$/, "");
  if (!raw) throw providerError(`Unsupported provider: ${provider}`, "invalid-config");
  return assertSafeUrl(raw);
}

function encodeRepoPath(repo) {
  return repo
    .split("/")
    .map((s) => encodeURIComponent(s))
    .join("/");
}

function validateRepo(repo) {
  const clean = (repo || "").trim().replace(/^\/+|\/+$/g, "");
  if (!clean.includes("/")) {
    throw providerError("Repository must be in owner/name format.", "invalid-config");
  }
  return clean;
}

function authHeaders(provider, token, extra = {}, authType = "") {
  const headers = { ...extra };
  if (token) {
    if (provider === "github") {
      headers.Authorization = `Bearer ${token}`;
      headers["X-GitHub-Api-Version"] = "2022-11-28";
    } else if (provider === "gitlab") {
      if (authType === "oauth") {
        headers.Authorization = `Bearer ${token}`;
      } else if (authType === "pat" || token.startsWith("glpat-") || token.length <= 32) {
        headers["PRIVATE-TOKEN"] = token;
      } else {
        headers.Authorization = `Bearer ${token}`;
      }
    } else if (provider === "bitbucket") {
      if (authType === "oauth") {
        headers.Authorization = `Bearer ${token}`;
      } else if (token.includes(":")) {
        headers.Authorization = `Basic ${btoa(token)}`;
      } else if (authType === "pat") {
        throw providerError("Bitbucket API tokens must be formatted as email:token.", "auth");
      } else {
        headers.Authorization = `Bearer ${token}`;
      }
    } else if (provider === "codeberg") {
      headers.Authorization = `token ${token}`;
    }
  }
  return headers;
}

async function fetchWithTimeout(fetchFn, url, init = {}, timeoutMs = 20_000) {
  if (typeof AbortController === "undefined" || init.signal) {
    return fetchFn(url, init);
  }
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: ac.signal });
  } catch (err) {
    if (err?.name === "AbortError") {
      throw providerError("Provider request timed out. Check your connection and retry.", "timeout");
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function checkResponse(resp) {
  if (resp.ok) return resp;
  if (resp.status === 401 || resp.status === 403) {
    throw providerError("Provider authentication failed or token lacks read access.", "auth-failed", resp.status);
  }
  if (resp.status === 404) {
    throw providerError("Repository or branch not found.", "not-found", resp.status);
  }
  if (resp.status === 429) {
    throw providerError("Provider rate limit reached. Wait and retry.", "rate-limited", resp.status);
  }
  throw providerError(`Provider returned HTTP ${resp.status}.`, "provider-error", resp.status);
}

export async function fetchVaultTree({
  provider,
  repo,
  branch = "main",
  token = "",
  baseUrl = "",
  fetchFn = fetch,
}) {
  const base = normalizeBase(provider, baseUrl);
  const cleanRepo = validateRepo(repo);
  const files = new Map();

  if (provider === "github" || provider === "codeberg") {
    const url = `${base}/repos/${cleanRepo}/git/trees/${encodeURIComponent(branch)}?recursive=1`;
    const resp = await checkResponse(
      await fetchFn(url, {
        headers: authHeaders(provider, token, {
          Accept: provider === "github" ? "application/vnd.github+json" : "application/json",
        }),
      })
    );
    const data = await resp.json();
    for (const item of data.tree || []) {
      if (item.type === "blob" && item.path) {
        files.set(item.path, { path: item.path, sha: item.sha || "" });
      }
    }
    return { files, branch, truncated: Boolean(data.truncated) };
  }

  if (provider === "gitlab") {
    const project = encodeURIComponent(cleanRepo);
    let page = "1";
    while (page) {
      const url = `${base}/projects/${project}/repository/tree?ref=${encodeURIComponent(
        branch
      )}&recursive=true&per_page=100&page=${encodeURIComponent(page)}`;
      const resp = await checkResponse(
        await fetchFn(url, { headers: authHeaders(provider, token) })
      );
      const items = await resp.json();
      for (const item of items || []) {
        if (item.type === "blob" && item.path) {
          files.set(item.path, { path: item.path, sha: item.id || "" });
        }
      }
      page = resp.headers.get("x-next-page") || "";
    }
    return { files, branch, truncated: false };
  }

  if (provider === "bitbucket") {
    const encodedRepo = encodeRepoPath(cleanRepo);
    let nextUrl = `${base}/repositories/${encodedRepo}/src/${encodeURIComponent(
      branch
    )}/?max_depth=10&pagelen=100`;
    let pages = 0;
    while (nextUrl && pages < 20) {
      pages += 1;
      const resp = await checkResponse(
        await fetchFn(nextUrl, { headers: authHeaders(provider, token) })
      );
      const data = await resp.json();
      for (const item of data.values || []) {
        if (item.type === "commit_file" && item.path) {
          files.set(item.path, { path: item.path, sha: item.commit?.hash || "" });
        }
      }
      nextUrl = data.next || "";
    }
    return { files, branch, truncated: false };
  }

  throw providerError(`Unsupported provider: ${provider}`, "invalid-config");
}

export async function fetchBlobBytes({
  provider,
  repo,
  branch = "main",
  path,
  sha = "",
  token = "",
  baseUrl = "",
  fetchFn = fetch,
}) {
  const base = normalizeBase(provider, baseUrl);
  const cleanRepo = validateRepo(repo);

  if (provider === "github") {
    const url = sha
      ? `${base}/repos/${cleanRepo}/git/blobs/${encodeURIComponent(sha)}`
      : `${base}/repos/${cleanRepo}/contents/${path
          .split("/")
          .map(encodeURIComponent)
          .join("/")}?ref=${encodeURIComponent(branch)}`;
    const resp = await checkResponse(
      await fetchFn(url, {
        headers: authHeaders(provider, token, {
          Accept: "application/vnd.github.raw+json",
        }),
      })
    );
    return new Uint8Array(await resp.arrayBuffer());
  }

  if (provider === "gitlab") {
    const project = encodeURIComponent(cleanRepo);
    if (sha) {
      const url = `${base}/projects/${project}/repository/blobs/${encodeURIComponent(sha)}/raw`;
      const resp = await checkResponse(
        await fetchFn(url, { headers: authHeaders(provider, token) })
      );
      return new Uint8Array(await resp.arrayBuffer());
    }
    const file = encodeURIComponent(path);
    const url = `${base}/projects/${project}/repository/files/${file}/raw?ref=${encodeURIComponent(
      branch
    )}`;
    const resp = await checkResponse(
      await fetchFn(url, { headers: authHeaders(provider, token) })
    );
    return new Uint8Array(await resp.arrayBuffer());
  }

  if (provider === "bitbucket") {
    const encodedRepo = encodeRepoPath(cleanRepo);
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    const url = `${base}/repositories/${encodedRepo}/src/${encodeURIComponent(branch)}/${encodedPath}`;
    const resp = await checkResponse(
      await fetchFn(url, { headers: authHeaders(provider, token) })
    );
    return new Uint8Array(await resp.arrayBuffer());
  }

  if (provider === "codeberg") {
    const encodedPath = path.split("/").map(encodeURIComponent).join("/");
    const url = `${base}/repos/${cleanRepo}/raw/${encodeURIComponent(branch)}/${encodedPath}`;
    const resp = await checkResponse(
      await fetchFn(url, { headers: authHeaders(provider, token) })
    );
    return new Uint8Array(await resp.arrayBuffer());
  }

  throw providerError(`Unsupported provider: ${provider}`, "invalid-config");
}

async function mapPool(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  async function worker() {
    while (next < items.length) {
      const idx = next++;
      results[idx] = await fn(items[idx], idx);
    }
  }
  const workers = Array.from({ length: Math.min(limit, items.length) }, worker);
  await Promise.all(workers);
  return results;
}

async function resolveCodebergCommitRef(opts) {
  if (opts.provider !== "codeberg") return opts.branch || "main";
  const base = normalizeBase(opts.provider, opts.baseUrl);
  const cleanRepo = validateRepo(opts.repo);
  const branch = opts.branch || "main";
  const fetchFn = opts.fetchFn || fetch;
  try {
    const url = `${base}/repos/${cleanRepo}/branches/${encodeURIComponent(branch)}`;
    const resp = await fetchFn(url, { headers: authHeaders("codeberg", opts.token || "") });
    if (resp.ok) {
      const data = await resp.json();
      if (data?.commit?.id) return data.commit.id;
    }
  } catch {
    // Fall back to branch ref if branch endpoint is unavailable.
  }
  return branch;
}

export async function fetchVaultBundle(opts) {
  const baseFetch = opts.fetchFn || fetch;
  const timedFetch = (url, init) => fetchWithTimeout(baseFetch, url, init);
  const pinnedBranch = await resolveCodebergCommitRef({ ...opts, fetchFn: timedFetch });
  const pinnedOpts = { ...opts, branch: pinnedBranch, fetchFn: timedFetch };
  const tree = await fetchVaultTree(pinnedOpts);
  if (tree.truncated) {
    throw providerError(
      "Repository tree was truncated by the provider API. Cannot load full vault safely.",
      "truncated-tree"
    );
  }
  if (!tree.files.has(".baluard")) {
    throw providerError("Not a Baluard vault repository (.baluard missing).", "invalid-vault");
  }
  const getBytes = async (path) => {
    const entry = tree.files.get(path);
    if (!entry) return null;
    return fetchBlobBytes({ ...pinnedOpts, path, sha: entry.sha });
  };
  const decoder = new TextDecoder();
  const getText = async (path) => {
    const b = await getBytes(path);
    return b ? decoder.decode(b) : null;
  };

  const [markerRaw, epochRaw, recoveryKitJson, recoveryJson, rkCanary, kdfParamsJson, kekCanary] =
    await Promise.all([
      getText(".baluard"),
      getText("meta/epoch.json"),
      getText("meta/recovery-kit.json"),
      getText("meta/recovery.json"),
      getBytes("meta/rk-canary.enc"),
      getText("meta/kdf-params.json"),
      getBytes("meta/kek-canary.enc"),
    ]);

  const marker = JSON.parse(markerRaw || "{}");
  if (!marker.vault_id) {
    throw providerError("Invalid .baluard marker: missing vault_id.", "invalid-vault");
  }
  if (!rkCanary) {
    throw providerError("Invalid vault: missing meta/rk-canary.enc.", "invalid-vault");
  }
  const epochObj = epochRaw ? JSON.parse(epochRaw) : {};
  const epoch = typeof epochObj.epoch === "number" ? epochObj.epoch : 1;

  const cipherPaths = [];
  let skippedCollections = 0;
  for (const path of tree.files.keys()) {
    const m = /^ciphers\/([0-9a-fA-F-]{36})\.enc$/.exec(path);
    if (m) {
      cipherPaths.push({ id: m[1], path });
    } else if (/^ciphers\/[^/]+\/([0-9a-fA-F-]{36})\.enc$/.test(path)) {
      skippedCollections += 1;
    }
  }

  const ciphers = await mapPool(cipherPaths, 12, async ({ id, path }) => ({
    id,
    bytes: await getBytes(path),
  }));

  return {
    vaultId: marker.vault_id,
    slug: marker.slug || "standalone",
    epoch,
    recoveryKitJson,
    recoveryJson,
    rkCanary,
    kdfParamsJson,
    kekCanary,
    ciphers,
    skippedCollections,
  };
}

function deviceClientId(provider) {
  if (provider === "github") return GITHUB_CLIENT_ID;
  if (provider === "gitlab") {
    const id = getGitLabClientId();
    if (!id) {
      throw providerError(
        "GitLab sign-in is not configured in this build. Use an access token instead.",
        "invalid-config"
      );
    }
    return id;
  }
  throw providerError(`Device sign-in is not available for ${provider}.`, "invalid-config");
}

export async function startDeviceFlow({ provider, baseUrl = "", fetchFn = fetch }) {
  const origin = normalizeAuthOrigin(provider, baseUrl);
  const clientId = deviceClientId(provider);
  const url =
    provider === "github"
      ? `${origin}/login/device/code`
      : `${origin}/oauth/authorize_device`;
  const scope = provider === "github" ? "repo" : "read_api";

  const resp = await fetchFn(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({ client_id: clientId, scope }).toString(),
  });
  if (!resp.ok) {
    throw providerError(`Sign-in could not start (HTTP ${resp.status}).`, "provider-error");
  }
  const data = await resp.json();
  const verificationUri = data.verification_uri_complete || data.verification_uri;
  if (!data.user_code || !data.device_code || !verificationUri) {
    throw providerError("Provider returned an incomplete sign-in response.", "provider-error");
  }
  try {
    assertSafeUrl(verificationUri);
  } catch {
    throw providerError("Provider returned an invalid sign-in URL.", "provider-error");
  }
  const clampInterval = (n) => Math.min(60, Math.max(5, Number(n) || 5));
  const now = Math.floor(Date.now() / 1000);
  return {
    provider,
    userCode: data.user_code,
    verificationUri,
    deviceCode: data.device_code,
    intervalSecs: clampInterval(data.interval),
    expiresAt: now + (Number(data.expires_in) || 600),
  };
}

export async function pollDeviceFlow({
  provider,
  deviceCode,
  baseUrl = "",
  intervalSecs = 5,
  expiresAt = 0,
  fetchFn = fetch,
}) {
  const clampInterval = (n) => Math.min(60, Math.max(5, Number(n) || 5));
  const now = Math.floor(Date.now() / 1000);
  if (expiresAt && now >= expiresAt) {
    return { status: "expired" };
  }
  const origin = normalizeAuthOrigin(provider, baseUrl);
  const clientId = deviceClientId(provider);
  const url =
    provider === "github"
      ? `${origin}/login/oauth/access_token`
      : `${origin}/oauth/token`;

  const resp = await fetchFn(url, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: clientId,
      device_code: deviceCode,
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    }).toString(),
  });

  if (resp.status === 429) {
    return { status: "slow_down", intervalSecs: clampInterval(intervalSecs + 5) };
  }
  if (!resp.ok && resp.status !== 400) {
    throw providerError(`Sign-in poll failed (HTTP ${resp.status}).`, "provider-error", resp.status);
  }
  const data = await resp.json();
  if (data.error === "authorization_pending") {
    return { status: "pending" };
  }
  if (data.error === "slow_down") {
    return { status: "slow_down", intervalSecs: clampInterval(Number(data.interval) || intervalSecs + 5) };
  }
  if (data.error === "expired_token") {
    return { status: "expired" };
  }
  if (data.error === "access_denied") {
    return { status: "denied", error: "Sign-in was cancelled." };
  }
  if (data.error === "unsupported_grant_type" || data.error === "incorrect_device_code") {
    throw providerError(
      data.error_description || "Device sign-in is not supported or invalid.",
      "auth-failed"
    );
  }
  if (data.error) {
    throw providerError(data.error_description || data.error, "auth-failed");
  }
  if (!data.access_token) {
    throw providerError("Provider did not return an access token.", "provider-error");
  }
  return {
    status: "authorized",
    token: data.access_token,
    refreshToken: data.refresh_token || "",
  };
}

export async function refreshOAuthToken({
  provider,
  refreshToken,
  baseUrl = "",
  fetchFn = fetch,
}) {
  if (provider !== "gitlab" || !refreshToken) {
    throw providerError("Session expired. Sign in again.", "auth-failed");
  }
  const origin = normalizeAuthOrigin(provider, baseUrl);
  const clientId = deviceClientId(provider);
  const resp = await fetchFn(`${origin}/oauth/token`, {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: new URLSearchParams({
      client_id: clientId,
      refresh_token: refreshToken,
      grant_type: "refresh_token",
    }).toString(),
  });
  if (!resp.ok) {
    throw providerError("Session expired. Sign in again.", "auth-failed");
  }
  const data = await resp.json();
  if (!data.access_token) {
    throw providerError("Session expired. Sign in again.", "auth-failed");
  }
  return {
    token: data.access_token,
    refreshToken: data.refresh_token || refreshToken,
  };
}

async function probeBaluardMarker({ provider, base, fullName, defaultBranch, token, authType, fetchFn }) {
  let url;
  const headers = authHeaders(provider, token, {}, authType);
  const encodedRepo = encodeRepoPath(fullName);
  if (provider === "github") {
    url = `${base}/repos/${encodedRepo}/contents/.baluard?ref=${encodeURIComponent(defaultBranch)}`;
    headers.Accept = "application/vnd.github+json";
  } else if (provider === "gitlab") {
    url = `${base}/projects/${encodeURIComponent(fullName)}/repository/files/.baluard?ref=${encodeURIComponent(defaultBranch)}`;
  } else if (provider === "bitbucket") {
    url = `${base}/repositories/${encodedRepo}/src/${encodeURIComponent(defaultBranch)}/.baluard`;
  } else if (provider === "codeberg") {
    url = `${base}/repos/${encodedRepo}/contents/.baluard?ref=${encodeURIComponent(defaultBranch)}`;
  } else {
    return false;
  }
  const resp = await fetchFn(url, { headers });
  if (
    resp.status === 429 ||
    (resp.status === 403 && resp.headers?.get?.("x-ratelimit-remaining") === "0")
  ) {
    throw providerError("Provider rate limit reached. Wait and retry.", "rate-limited", resp.status);
  }
  return resp.ok;
}

export async function listVaultRepos({ provider, token, authType = "", baseUrl = "", fetchFn = fetch }) {
  const base = normalizeBase(provider, baseUrl);
  if (!token) {
    throw providerError("Sign in or paste an access token first.", "auth-failed");
  }
  const rawRepos = [];
  const maxPages = 3;
  if (provider === "github") {
    for (let page = 1; page <= maxPages; page++) {
      const resp = await checkResponse(
        await fetchFn(
          `${base}/user/repos?affiliation=owner,collaborator&per_page=100&sort=updated&page=${page}`,
          {
            headers: authHeaders("github", token, {
              Accept: "application/vnd.github+json",
            }, authType),
          }
        )
      );
      const items = (await resp.json()) || [];
      for (const r of items) {
        rawRepos.push({
          fullName: r.full_name,
          defaultBranch: r.default_branch || "main",
          isPrivate: Boolean(r.private),
        });
      }
      if (items.length < 100) break;
    }
  } else if (provider === "gitlab") {
    for (let page = 1; page <= maxPages; page++) {
      const resp = await checkResponse(
        await fetchFn(
          `${base}/projects?membership=true&simple=true&per_page=100&order_by=last_activity_at&page=${page}`,
          {
            headers: authHeaders("gitlab", token, {}, authType),
          }
        )
      );
      const items = (await resp.json()) || [];
      for (const r of items) {
        rawRepos.push({
          fullName: r.path_with_namespace,
          defaultBranch: r.default_branch || "main",
          isPrivate: r.visibility === "private",
        });
      }
      if (items.length < 100) break;
    }
  } else if (provider === "bitbucket") {
    let nextUrl = `${base}/repositories?role=member&pagelen=100`;
    for (let page = 1; page <= maxPages && nextUrl; page++) {
      const resp = await checkResponse(
        await fetchFn(nextUrl, {
          headers: authHeaders("bitbucket", token, {}, authType),
        })
      );
      const data = (await resp.json()) || {};
      for (const r of data.values || []) {
        rawRepos.push({
          fullName: r.full_name,
          defaultBranch: r.mainbranch?.name || "main",
          isPrivate: r.is_private !== false,
        });
      }
      nextUrl = data.next || "";
    }
  } else if (provider === "codeberg") {
    for (let page = 1; page <= maxPages; page++) {
      const resp = await checkResponse(
        await fetchFn(`${base}/user/repos?limit=50&page=${page}`, {
          headers: authHeaders("codeberg", token, {}, authType),
        })
      );
      const items = (await resp.json()) || [];
      for (const r of items) {
        rawRepos.push({
          fullName: r.full_name,
          defaultBranch: r.default_branch || "main",
          isPrivate: Boolean(r.private),
        });
      }
      if (items.length < 50) break;
    }
  } else {
    throw providerError(`Unsupported provider: ${provider}`, "invalid-config");
  }

  const valid = rawRepos.filter((r) => r.fullName);
  const probed = await mapPool(valid, 6, async (r) => ({
    ...r,
    isVault: await probeBaluardMarker({
      provider,
      base,
      fullName: r.fullName,
      defaultBranch: r.defaultBranch,
      token,
      authType,
      fetchFn,
    }),
  }));

  return probed.filter((r) => r.isVault);
}

// ── GitHub Git Data API for refs/notes/baluard-msgs (ADR 0119) ─────────────

async function ghJson(url, opts = {}) {
  const { token, authType = "", fetchFn = fetch, method = "GET", body } = opts;
  const resp = await fetchWithTimeout(fetchFn, url, {
    method,
    headers: authHeaders("github", token, body ? { "Content-Type": "application/json" } : {}, authType),
    body: body ? JSON.stringify(body) : undefined,
  });
  if (resp.status === 404) return { status: 404, data: null, headers: resp.headers };
  if (resp.status === 422) return { status: 422, data: await resp.json().catch(() => null), headers: resp.headers };
  if (resp.status === 401 || resp.status === 403) {
    if (resp.status === 403) {
      const remaining = resp.headers?.get?.("x-ratelimit-remaining");
      const errBody = await resp.text().catch(() => "");
      if (remaining === "0" || /rate limit/i.test(errBody)) {
        throw providerError("GitHub rate limit reached. Wait a moment and retry.", "rate-limited", 403);
      }
    }
    throw providerError("GitHub authentication failed or token lacks repo write access.", "auth-failed", resp.status);
  }
  if (!resp.ok) {
    throw providerError(`GitHub API error (${resp.status}).`, "provider-error");
  }
  return { status: resp.status, data: await resp.json(), headers: resp.headers };
}

export async function fetchGitHubRootCommitSha({ repo, branch = "main", token, baseUrl = "", authType = "", fetchFn = fetch }) {
  const base = normalizeBase("github", baseUrl);
  const cleanRepo = validateRepo(repo);
  const first = await ghJson(
    `${base}/repos/${cleanRepo}/commits?sha=${encodeURIComponent(branch)}&per_page=1`,
    { token, authType, fetchFn }
  );
  if (!Array.isArray(first.data) || first.data.length === 0) {
    throw providerError("Could not locate vault root commit.", "invalid-vault");
  }
  const link = first.headers?.get?.("link") || "";
  const lastMatch = /<([^>]+)>;\s*rel="last"/.exec(link);
  if (!lastMatch) {
    return first.data[0].sha;
  }
  const last = await ghJson(lastMatch[1], { token, authType, fetchFn });
  if (!Array.isArray(last.data) || last.data.length === 0) {
    return first.data[0].sha;
  }
  return last.data[last.data.length - 1].sha;
}

export async function postGitHubMsgBusEntry({
  repo,
  branch = "main",
  token,
  baseUrl = "",
  authType = "",
  entryPath,
  entryJson,
  fetchFn = fetch,
}) {
  const base = normalizeBase("github", baseUrl);
  const cleanRepo = validateRepo(repo);
  const blobRes = await ghJson(`${base}/repos/${cleanRepo}/git/blobs`, {
    token,
    authType,
    fetchFn,
    method: "POST",
    body: { content: entryJson, encoding: "utf-8" },
  });
  const blobSha = blobRes.data?.sha;
  if (!blobSha) {
    throw providerError("Failed to create message blob on GitHub.", "provider-error");
  }

  for (let attempt = 0; attempt < 4; attempt += 1) {
    const refRes = await ghJson(`${base}/repos/${cleanRepo}/git/ref/notes/baluard-msgs`, {
      token,
      authType,
      fetchFn,
    });
    const refExists = refRes.status === 200 && refRes.data?.object?.sha;
    let parentSha;
    let baseTreeSha = null;
    if (refExists) {
      parentSha = refRes.data.object.sha;
      const commitRes = await ghJson(`${base}/repos/${cleanRepo}/git/commits/${parentSha}`, {
        token,
        authType,
        fetchFn,
      });
      baseTreeSha = commitRes.data?.tree?.sha || null;
      if (!baseTreeSha) {
        throw providerError("Failed to read message board commit tree.", "provider-error");
      }
    } else {
      parentSha = await fetchGitHubRootCommitSha({ repo: cleanRepo, branch, token, baseUrl, authType, fetchFn });
    }

    const treeBody = {
      tree: [{ path: entryPath, mode: "100644", type: "blob", sha: blobSha }],
    };
    if (baseTreeSha) treeBody.base_tree = baseTreeSha;
    const treeRes = await ghJson(`${base}/repos/${cleanRepo}/git/trees`, {
      token,
      authType,
      fetchFn,
      method: "POST",
      body: treeBody,
    });
    const treeSha = treeRes.data?.sha;
    if (!treeSha) {
      throw providerError("Failed to create message board tree on GitHub.", "provider-error");
    }

    const commitRes = await ghJson(`${base}/repos/${cleanRepo}/git/commits`, {
      token,
      authType,
      fetchFn,
      method: "POST",
      body: {
        message: "baluard-msgs: standalone access request",
        tree: treeSha,
        parents: [parentSha],
      },
    });
    const newCommitSha = commitRes.data?.sha;
    if (!newCommitSha) {
      throw providerError("Failed to create message board commit on GitHub.", "provider-error");
    }

    if (refExists) {
      const patchRes = await ghJson(`${base}/repos/${cleanRepo}/git/refs/notes/baluard-msgs`, {
        token,
        authType,
        fetchFn,
        method: "PATCH",
        body: { sha: newCommitSha, force: false },
      });
      if (patchRes.status === 422) continue;
      return newCommitSha;
    } else {
      const createRes = await ghJson(`${base}/repos/${cleanRepo}/git/refs`, {
        token,
        authType,
        fetchFn,
        method: "POST",
        body: { ref: "refs/notes/baluard-msgs", sha: newCommitSha },
      });
      if (createRes.status === 422) continue;
      return newCommitSha;
    }
  }
  throw providerError("Concurrent update conflict on message board; retry.", "conflict");
}

export async function pollGitHubAccessResponse({
  repo,
  token,
  baseUrl = "",
  authType = "",
  reqId,
  seenShas = null,
  fetchFn = fetch,
}) {
  const base = normalizeBase("github", baseUrl);
  const cleanRepo = validateRepo(repo);
  const refRes = await ghJson(`${base}/repos/${cleanRepo}/git/ref/notes/baluard-msgs`, {
    token,
    authType,
    fetchFn,
  });
  if (refRes.status === 404 || !refRes.data?.object?.sha) return null;
  const commitRes = await ghJson(`${base}/repos/${cleanRepo}/git/commits/${refRes.data.object.sha}`, {
    token,
    authType,
    fetchFn,
  });
  const rootTreeSha = commitRes.data?.tree?.sha;
  if (!rootTreeSha) return null;

  // Walk msgs -> access non-recursively so large vaults never hit ?recursive=1 truncation.
  const rootTreeRes = await ghJson(`${base}/repos/${cleanRepo}/git/trees/${rootTreeSha}`, {
    token,
    authType,
    fetchFn,
  });
  const msgsEntry = (Array.isArray(rootTreeRes.data?.tree) ? rootTreeRes.data.tree : []).find(
    (e) => e.type === "tree" && e.path === "msgs"
  );
  if (!msgsEntry?.sha) return null;

  const msgsTreeRes = await ghJson(`${base}/repos/${cleanRepo}/git/trees/${msgsEntry.sha}`, {
    token,
    authType,
    fetchFn,
  });
  const accessEntry = (Array.isArray(msgsTreeRes.data?.tree) ? msgsTreeRes.data.tree : []).find(
    (e) => e.type === "tree" && e.path === "access"
  );
  if (!accessEntry?.sha) return null;

  const accessTreeRes = await ghJson(`${base}/repos/${cleanRepo}/git/trees/${accessEntry.sha}`, {
    token,
    authType,
    fetchFn,
  });
  const accessBlobs = (Array.isArray(accessTreeRes.data?.tree) ? accessTreeRes.data.tree : []).filter(
    (e) => e.type === "blob" && typeof e.path === "string" && e.path.endsWith(".json")
  );
  // Check newest first by filename timestamp.
  accessBlobs.sort((a, b) => (b.path > a.path ? 1 : -1));
  const decoder = new TextDecoder();
  for (const item of accessBlobs) {
    if (seenShas?.has(item.sha)) continue;
    const bytes = await fetchBlobBytes({
      provider: "github",
      baseUrl,
      repo: cleanRepo,
      sha: item.sha,
      token,
      authType,
      fetchFn,
    });
    if (!bytes) continue;
    seenShas?.add(item.sha);
    let doc;
    try {
      doc = JSON.parse(decoder.decode(bytes));
    } catch {
      continue;
    }
    if (!doc || doc.body?.req_id !== reqId) continue;
    if (doc.type === "access.grant" && typeof doc.enc === "string") {
      return { status: "granted", enc: doc.enc, epoch: doc.body?.epoch, sha: item.sha };
    }
  }
  return null;
}
