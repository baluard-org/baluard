import { describe, it, expect, vi } from "vitest";
import { fetchVaultTree, fetchBlobBytes, fetchVaultBundle } from "../src/git-provider.js";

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
      expect(init.headers["PRIVATE-TOKEN"]).toBe("gl_tok");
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
      token: "gl_tok",
      fetchFn: fetchMock,
    });
    expect(tree.files.has(".baluard")).toBe(true);
    expect(tree.files.has("ciphers/c2.enc")).toBe(true);

    const raw = await fetchBlobBytes({
      provider: "gitlab",
      repo: "group/vault",
      branch: "main",
      path: "ciphers/c2.enc",
      token: "gl_tok",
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
});
