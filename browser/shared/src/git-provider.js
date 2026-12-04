// Read-only Git provider client for standalone browser mode (ADR 0118).
// Uses extension host_permissions to fetch encrypted vault files directly
// over provider HTTPS APIs without local software.

const DEFAULT_BASES = {
  github: "https://api.github.com",
  gitlab: "https://gitlab.com/api/v4",
  codeberg: "https://codeberg.org/api/v1",
};

function providerError(message, code) {
  const e = new Error(message);
  e.code = code;
  return e;
}

function normalizeBase(provider, baseUrl) {
  const raw = (baseUrl || DEFAULT_BASES[provider] || "").trim().replace(/\/+$/, "");
  if (!raw) throw providerError(`Unsupported provider: ${provider}`, "invalid-config");
  return raw;
}

function validateRepo(repo) {
  const clean = (repo || "").trim().replace(/^\/+|\/+$/g, "");
  if (!clean.includes("/")) {
    throw providerError("Repository must be in owner/name format.", "invalid-config");
  }
  return clean;
}

function authHeaders(provider, token, extra = {}) {
  const headers = { ...extra };
  if (token) {
    if (provider === "github") {
      headers.Authorization = `Bearer ${token}`;
      headers["X-GitHub-Api-Version"] = "2022-11-28";
    } else if (provider === "gitlab") {
      headers["PRIVATE-TOKEN"] = token;
    } else if (provider === "codeberg") {
      headers.Authorization = `token ${token}`;
    }
  }
  return headers;
}

async function checkResponse(resp) {
  if (resp.ok) return resp;
  if (resp.status === 401 || resp.status === 403) {
    throw providerError("Provider authentication failed or token lacks read access.", "auth-failed");
  }
  if (resp.status === 404) {
    throw providerError("Repository or branch not found.", "not-found");
  }
  if (resp.status === 429) {
    throw providerError("Provider rate limit reached. Wait and retry.", "rate-limited");
  }
  throw providerError(`Provider returned HTTP ${resp.status}.`, "provider-error");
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
  const pinnedBranch = await resolveCodebergCommitRef(opts);
  const pinnedOpts = { ...opts, branch: pinnedBranch };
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

  const ciphers = await mapPool(cipherPaths, 6, async ({ id, path }) => ({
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
