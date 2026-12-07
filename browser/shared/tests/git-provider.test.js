import { describe, it, expect, vi } from "vitest";
import {
  fetchVaultTree,
  fetchBlobBytes,
  fetchVaultBundle,
  startDeviceFlow,
  pollDeviceFlow,
  listVaultRepos,
} from "../src/git-provider.js";

function jsonResp(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function bytesResp(bytes, status = 200) {
  return new Response(bytes, { status });
}

describe("git-provider", () => {
  it("fetches GitHub recursive tree and raw blob", async () => {
    const fetchMock = vi.fn(async (url, init) => {
      expect(init.headers.Authorization).toBe("Bearer pat_123");
      if (url.includes("/git/trees/")) {
        return jsonResp({
          truncated: false,
          tree: [
            { path: ".baluard", type: "blob", sha: "sha-baluard" },
            { path: "ciphers/abc.enc", type: "blob", sha: "sha-cipher" },
            { path: "ciphers", type: "tree", sha: "sha-dir" },
          ],
        });
      }
      if (url.includes("/git/blobs/sha-baluard")) {
        return bytesResp(new TextEncoder().encode('{"vault_id":"v1","slug":"personal"}'));
      }
      throw new Error("unexpected url: " + url);
    });

    const tree = await fetchVaultTree({
      provider: "github",
      repo: "esteban/vault",
      branch: "main",
      token: "pat_123",
      fetchFn: fetchMock,
    });
    expect(tree.files.size).toBe(2);
    expect(tree.files.get(".baluard").sha).toBe("sha-baluard");

    const bytes = await fetchBlobBytes({
      provider: "github",
      repo: "esteban/vault",
      branch: "main",
      path: ".baluard",
      sha: "sha-baluard",
      token: "pat_123",
      fetchFn: fetchMock,
    });
    expect(new TextDecoder().decode(bytes)).toContain("personal");
  });

  it("paginates GitLab tree and fetches raw file", async () => {
    const fetchMock = vi.fn(async (url, init) => {
      expect(init.headers["PRIVATE-TOKEN"]).toBe("glpat-tok");
      if (url.includes("page=2")) {
        return jsonResp([{ path: "ciphers/c2.enc", type: "blob", id: "2" }], 200, {
          "x-next-page": "",
        });
      }
      if (url.includes("/repository/tree")) {
        return jsonResp([{ path: ".baluard", type: "blob", id: "1" }], 200, {
          "x-next-page": "2",
        });
      }
      if (url.includes("/repository/files/")) {
        return bytesResp(new Uint8Array([1, 2, 3]));
      }
      throw new Error("unexpected url: " + url);
    });

    const tree = await fetchVaultTree({
      provider: "gitlab",
      repo: "group/vault",
      branch: "main",
      token: "glpat-tok",
      fetchFn: fetchMock,
    });
    expect(tree.files.has(".baluard")).toBe(true);
    expect(tree.files.has("ciphers/c2.enc")).toBe(true);

    const raw = await fetchBlobBytes({
      provider: "gitlab",
      repo: "group/vault",
      branch: "main",
      path: "ciphers/c2.enc",
      token: "glpat-tok",
      fetchFn: fetchMock,
    });
    expect(Array.from(raw)).toEqual([1, 2, 3]);
  });

  it("fetches Codeberg tree and raw file", async () => {
    const fetchMock = vi.fn(async (url, init) => {
      expect(init.headers.Authorization).toBe("token cb_tok");
      if (url.includes("/git/trees/")) {
        return jsonResp({
          tree: [{ path: ".baluard", type: "blob", sha: "cb-1" }],
        });
      }
      if (url.includes("/raw/main/")) {
        return bytesResp(new TextEncoder().encode("ok"));
      }
      throw new Error("unexpected url: " + url);
    });

    const tree = await fetchVaultTree({
      provider: "codeberg",
      repo: "user/vault",
      branch: "main",
      token: "cb_tok",
      fetchFn: fetchMock,
    });
    expect(tree.files.has(".baluard")).toBe(true);

    const raw = await fetchBlobBytes({
      provider: "codeberg",
      repo: "user/vault",
      branch: "main",
      path: ".baluard",
      token: "cb_tok",
      fetchFn: fetchMock,
    });
    expect(new TextDecoder().decode(raw)).toBe("ok");
  });

  it("classifies 401/403 as auth-failed and 404 as not-found", async () => {
    const authFail = vi.fn(async () => jsonResp({ message: "Bad credentials" }, 401));
    await expect(
      fetchVaultTree({ provider: "github", repo: "a/b", branch: "main", token: "bad", fetchFn: authFail })
    ).rejects.toMatchObject({ code: "auth-failed" });

    const notFound = vi.fn(async () => jsonResp({ message: "Not Found" }, 404));
    await expect(
      fetchVaultTree({ provider: "github", repo: "a/b", branch: "main", token: "ok", fetchFn: notFound })
    ).rejects.toMatchObject({ code: "not-found" });
  });

  it("fetchVaultBundle loads metadata and ciphers", async () => {
    const enc = (s) => new TextEncoder().encode(s);
    const files = {
      ".baluard": enc('{"version":1,"vault_id":"11111111-1111-1111-1111-111111111111","slug":"demo"}'),
      "meta/epoch.json": enc('{"epoch":2}'),
      "meta/recovery-kit.json": enc('{"format":2}'),
      "meta/rk-canary.enc": new Uint8Array([4, 5, 6]),
      "ciphers/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa.enc": new Uint8Array([9, 8, 7]),
      "ciphers/col1/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb.enc": new Uint8Array([1, 2, 3]),
    };
    const fetchMock = vi.fn(async (url) => {
      if (url.includes("/git/trees/")) {
        return jsonResp({
          tree: Object.keys(files).map((p) => ({ path: p, type: "blob", sha: `sha:${p}` })),
        });
      }
      const m = url.match(/\/git\/blobs\/([^/]+)$/);
      if (m) {
        const key = decodeURIComponent(m[1]).slice(4);
        return bytesResp(files[key]);
      }
      throw new Error("unexpected: " + url);
    });

    const bundle = await fetchVaultBundle({
      provider: "github",
      repo: "esteban/vault",
      branch: "main",
      token: "pat",
      fetchFn: fetchMock,
    });
    expect(bundle.vaultId).toBe("11111111-1111-1111-1111-111111111111");
    expect(bundle.epoch).toBe(2);
    expect(bundle.recoveryKitJson).toBe('{"format":2}');
    expect(bundle.ciphers).toHaveLength(1);
    expect(bundle.ciphers[0].id).toBe("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa");
    expect(bundle.skippedCollections).toBe(1);
  });

  it("fetchVaultBundle fails closed on truncated tree or missing rk-canary.enc", async () => {
    const truncatedFetch = vi.fn(async () =>
      jsonResp({ truncated: true, tree: [{ path: ".baluard", type: "blob", sha: "1" }] })
    );
    await expect(
      fetchVaultBundle({
        provider: "github",
        repo: "esteban/vault",
        branch: "main",
        fetchFn: truncatedFetch,
      })
    ).rejects.toMatchObject({ code: "truncated-tree" });

    const enc = (s) => new TextEncoder().encode(s);
    const noCanaryFiles = {
      ".baluard": enc('{"version":1,"vault_id":"11111111-1111-1111-1111-111111111111"}'),
      "meta/recovery-kit.json": enc('{"format":2}'),
    };
    const noCanaryFetch = vi.fn(async (url) => {
      if (url.includes("/git/trees/")) {
        return jsonResp({
          tree: Object.keys(noCanaryFiles).map((p) => ({ path: p, type: "blob", sha: `sha:${p}` })),
        });
      }
      const m = url.match(/\/git\/blobs\/([^/]+)$/);
      if (m) return bytesResp(noCanaryFiles[decodeURIComponent(m[1]).slice(4)]);
      throw new Error("unexpected: " + url);
    });
    await expect(
      fetchVaultBundle({
        provider: "github",
        repo: "esteban/vault",
        branch: "main",
        fetchFn: noCanaryFetch,
      })
    ).rejects.toMatchObject({ code: "invalid-vault" });
  });

  it("runs GitHub device flow start and poll states", async () => {
    const startFetch = vi.fn(async () =>
      jsonResp({
        user_code: "ABCD-1234",
        device_code: "dev_123",
        verification_uri_complete: "https://github.com/login/device?user_code=ABCD-1234",
        interval: 5,
        expires_in: 600,
      })
    );
    const sess = await startDeviceFlow({ provider: "github", fetchFn: startFetch });
    expect(sess.userCode).toBe("ABCD-1234");
    expect(sess.verificationUri).toContain("https://github.com/login/device");

    const pendingFetch = vi.fn(async () => jsonResp({ error: "authorization_pending" }, 400));
    expect(
      await pollDeviceFlow({ provider: "github", deviceCode: "dev_123", fetchFn: pendingFetch })
    ).toEqual({ status: "pending" });

    const slowFetch = vi.fn(async () => jsonResp({ error: "slow_down" }, 400));
    expect(
      await pollDeviceFlow({
        provider: "github",
        deviceCode: "dev_123",
        intervalSecs: 5,
        fetchFn: slowFetch,
      })
    ).toEqual({ status: "slow_down", intervalSecs: 10 });

    const okFetch = vi.fn(async () => jsonResp({ access_token: "gho_abc" }, 200));
    expect(
      await pollDeviceFlow({ provider: "github", deviceCode: "dev_123", fetchFn: okFetch })
    ).toEqual({ status: "authorized", token: "gho_abc", refreshToken: "" });

    const badUriFetch = vi.fn(async () =>
      jsonResp({
        user_code: "ABCD-1234",
        device_code: "dev_123",
        verification_uri: "http://evil.example/login",
      })
    );
    await expect(
      startDeviceFlow({ provider: "github", fetchFn: badUriFetch })
    ).rejects.toMatchObject({ code: "provider-error" });
  });

  it("listVaultRepos probes .baluard and returns only Baluard vaults", async () => {
    const fetchMock = vi.fn(async (url, init) => {
      if (url.includes("/user/repos")) {
        expect(init.headers.Authorization).toBe("Bearer gho_tok");
        return jsonResp([
          { full_name: "user/notes", default_branch: "main", private: true },
          { full_name: "user/my-vault", default_branch: "main", private: true },
        ]);
      }
      if (url.includes("/repos/user/my-vault/contents/.baluard")) {
        return jsonResp({ name: ".baluard" }, 200);
      }
      if (url.includes("/repos/user/notes/contents/.baluard")) {
        return jsonResp({ message: "Not Found" }, 404);
      }
      throw new Error("unexpected url: " + url);
    });

    const repos = await listVaultRepos({
      provider: "github",
      token: "gho_tok",
      fetchFn: fetchMock,
    });
    expect(repos.map((r) => [r.fullName, r.isVault])).toEqual([
      ["user/my-vault", true],
    ]);
  });

  it("validates custom baseUrl (rejects non-loopback http, file, userinfo)", async () => {
    for (const bad of [
      "http://evil.example/api",
      "file:///etc/passwd",
      "https://user:pass@git.example/api",
      "not-a-url",
    ]) {
      await expect(
        listVaultRepos({
          provider: "github",
          token: "gho_tok",
          baseUrl: bad,
          fetchFn: vi.fn(),
        })
      ).rejects.toMatchObject({ code: "invalid-config" });
    }

    const okFetch = vi.fn(async () => jsonResp([], 200));
    await expect(
      listVaultRepos({
        provider: "github",
        token: "gho_tok",
        baseUrl: "http://localhost:3000/api/v1",
        fetchFn: okFetch,
      })
    ).resolves.toEqual([]);
  });

  it("handles device flow denied, expired, clamped interval, and GitLab legacy PAT headers", async () => {
    const hugeInterval = vi.fn(async () =>
      jsonResp({
        user_code: "ABCD-1234",
        device_code: "dev_123",
        verification_uri: "https://github.com/login/device",
        interval: 999999,
      })
    );
    const started = await startDeviceFlow({ provider: "github", fetchFn: hugeInterval });
    expect(started.intervalSecs).toBe(60);

    const denied = vi.fn(async () => jsonResp({ error: "access_denied" }, 400));
    expect(
      await pollDeviceFlow({ provider: "github", deviceCode: "dev_123", fetchFn: denied })
    ).toMatchObject({ status: "denied" });

    const expired = vi.fn(async () => jsonResp({ error: "expired_token" }, 400));
    expect(
      await pollDeviceFlow({ provider: "github", deviceCode: "dev_123", fetchFn: expired })
    ).toEqual({ status: "expired" });

    const unsupported = vi.fn(async () => jsonResp({ error: "unsupported_grant_type" }, 400));
    await expect(
      pollDeviceFlow({ provider: "github", deviceCode: "dev_123", fetchFn: unsupported })
    ).rejects.toMatchObject({ code: "auth-failed" });

    const glFetch = vi.fn(async (_url, init) => {
      expect(init.headers["PRIVATE-TOKEN"]).toBe("legacy20charpat12345");
      expect(init.headers.Authorization).toBeUndefined();
      return jsonResp([], 200);
    });
    await listVaultRepos({
      provider: "gitlab",
      token: "legacy20charpat12345",
      fetchFn: glFetch,
    });
  });

  it("surfaces rate-limit errors during repo probing instead of swallowing them", async () => {
    const rlFetch = vi.fn(async (url) => {
      if (url.includes("/user/repos")) {
        return jsonResp([{ full_name: "user/vault", default_branch: "main", private: true }]);
      }
      return jsonResp({ message: "rate limit" }, 429);
    });
    await expect(
      listVaultRepos({ provider: "github", token: "gho_tok", fetchFn: rlFetch })
    ).rejects.toMatchObject({ code: "rate-limited" });
  });

  it("fetches Bitbucket tree, raw file, and lists vault repos with Basic email:token auth", async () => {
    const expectedBasic = `Basic ${btoa("alice@example.com:bb_api_tok")}`;
    const fetchMock = vi.fn(async (url, init) => {
      expect(init.headers.Authorization).toBe(expectedBasic);
      if (url.includes("/repositories/ws/vault/src/main/?page=2")) {
        return jsonResp({
          values: [
            { type: "commit_file", path: "meta/epoch.json", commit: { hash: "bb-2" } },
          ],
        });
      }
      if (url.includes("/repositories/ws/vault/src/main/?")) {
        return jsonResp({
          values: [
            { type: "commit_directory", path: "meta" },
            { type: "commit_file", path: ".baluard", commit: { hash: "bb-1" } },
          ],
          next: "https://api.bitbucket.org/2.0/repositories/ws/vault/src/main/?page=2",
        });
      }
      if (url.endsWith("/repositories/ws/vault/src/main/.baluard")) {
        return bytesResp(new TextEncoder().encode("bb-marker"));
      }
      if (url.endsWith("/repositories/ws/other/src/main/.baluard")) {
        return jsonResp({ error: "not found" }, 404);
      }
      if (url.includes("/repositories?role=member")) {
        return jsonResp({
          values: [
            { full_name: "ws/vault", mainbranch: { name: "main" }, is_private: true },
            { full_name: "ws/other", mainbranch: { name: "main" }, is_private: false },
          ],
        });
      }
      throw new Error("unexpected url: " + url);
    });

    const tree = await fetchVaultTree({
      provider: "bitbucket",
      repo: "ws/vault",
      branch: "main",
      token: "alice@example.com:bb_api_tok",
      fetchFn: fetchMock,
    });
    expect(tree.files.size).toBe(2);
    expect(tree.files.has(".baluard")).toBe(true);
    expect(tree.files.has("meta/epoch.json")).toBe(true);

    const raw = await fetchBlobBytes({
      provider: "bitbucket",
      repo: "ws/vault",
      branch: "main",
      path: ".baluard",
      token: "alice@example.com:bb_api_tok",
      fetchFn: fetchMock,
    });
    expect(new TextDecoder().decode(raw)).toBe("bb-marker");

    const vaults = await listVaultRepos({
      provider: "bitbucket",
      token: "alice@example.com:bb_api_tok",
      fetchFn: fetchMock,
    });
    expect(vaults).toEqual([
      {
        fullName: "ws/vault",
        defaultBranch: "main",
        isPrivate: true,
        isVault: true,
      },
    ]);
  });

  it("uses Bearer for Bitbucket OAuth and rejects bare Bitbucket PATs without email:token", async () => {
    const oauthFetch = vi.fn(async (_url, init) => {
      expect(init.headers.Authorization).toBe("Bearer bb_oauth_tok");
      return jsonResp({ values: [] });
    });
    const empty = await listVaultRepos({
      provider: "bitbucket",
      token: "bb_oauth_tok",
      authType: "oauth",
      fetchFn: oauthFetch,
    });
    expect(empty).toEqual([]);

    await expect(
      listVaultRepos({
        provider: "bitbucket",
        token: "bare_token_no_colon",
        authType: "pat",
        fetchFn: vi.fn(),
      })
    ).rejects.toMatchObject({ code: "auth" });
  });
});
