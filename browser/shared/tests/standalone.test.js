import { describe, it, expect, vi } from "vitest";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { loadWasmCore } from "../src/wasm-core.js";
import { createStandaloneManager } from "../src/standalone.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const wasmPath = resolve(__dirname, "../wasm/baluard_browser_wasm.wasm");

describe("wasm-core + standalone manager", () => {
  it("loads the compiled wasm32 binary and rejects locked reads", async () => {
    const wasmBytes = readFileSync(wasmPath);
    const mgr = createStandaloneManager({
      loadWasm: () => loadWasmCore({ wasmBytes }),
      fetchBundle: vi.fn(),
    });

    const ping = await mgr.handleAction("ping");
    expect(JSON.parse(ping.payload).mode).toBe("standalone");

    await expect(mgr.handleAction("bridge.match", { url: "https://example.com" })).rejects.toMatchObject({
      code: "locked",
    });
  });

  it("refuses all write actions with read-only", async () => {
    const mgr = createStandaloneManager({
      loadWasm: vi.fn(),
      fetchBundle: vi.fn(),
    });

    for (const action of ["vault.add", "vault.update", "passkey.create", "generator.history_add"]) {
      await expect(mgr.handleAction(action, {})).rejects.toMatchObject({
        code: "read-only",
      });
    }
  });

  it("unlocks, matches, gets cipher, computes totp, and wipes cleanly", async () => {
    const fakeWasm = {
      call: vi.fn((op, req) => {
        if (op === "unlock") return { vault_id: "v1", epoch: 1 };
        if (op === "load_ciphers") return { loaded: 1, skipped: 0 };
        if (op === "match_url") {
          return { matches: [{ id: "c1", name: "GitHub", username: "u", totp: true, totp_period: 30, vault_slug: "personal" }] };
        }
        if (op === "search") {
          return { ciphers: [{ id: "c1", name: "GitHub", username: "u", vault_slug: "personal" }] };
        }
        if (op === "get_cipher") return { id: req.id, username: "u", password: "pw", totp: true };
        if (op === "totp_code") return { code: "123456", period: 30, remaining: 12 };
        return {};
      }),
      wipe: vi.fn(),
    };

    const mgr = createStandaloneManager({
      loadWasm: async () => fakeWasm,
      fetchBundle: async () => ({
        vaultId: "11111111-1111-1111-1111-111111111111",
        slug: "personal",
        epoch: 1,
        recoveryKitJson: "{}",
        ciphers: [{ id: "c1", bytes: new Uint8Array([1, 2, 3]) }],
      }),
      nowSecs: () => 1000,
    });

    const unlocked = JSON.parse(
      (
        await mgr.handleAction("standalone.unlock", {
          provider: "github",
          repo: "esteban/vault",
          branch: "main",
          token: "pat_ro",
          phrase: "word ".repeat(24).trim(),
          masterPassword: "pw",
        })
      ).payload
    );
    expect(unlocked.unlocked).toBe(true);
    expect(unlocked.readOnly).toBe(true);
    expect(unlocked.loaded).toBe(1);

    const matched = JSON.parse(
      (await mgr.handleAction("bridge.match", { url: "https://github.com" })).payload
    );
    expect(matched.matches).toHaveLength(1);
    expect(matched.readOnly).toBe(true);

    const searched = JSON.parse(
      (await mgr.handleAction("bridge.search", { query: "git" })).payload
    );
    expect(searched.matches).toHaveLength(1);
    expect(searched.matches[0].name).toBe("GitHub");

    const got = JSON.parse((await mgr.handleAction("vault.get", { id: "c1" })).payload);
    expect(got.password).toBe("pw");

    const totp = JSON.parse((await mgr.handleAction("cipher.totp_code", { id: "c1" })).payload);
    expect(totp.code).toBe("123456");

    await mgr.handleAction("standalone.lock");
    expect(fakeWasm.wipe).toHaveBeenCalledTimes(1);
    expect(mgr.status().unlocked).toBe(false);
    await expect(mgr.handleAction("bridge.match", { url: "https://github.com" })).rejects.toMatchObject({
      code: "locked",
    });
  });

  it("wipes real wasm instance and rejects calls after wipe", async () => {
    const wasmBytes = readFileSync(wasmPath);
    const core = await loadWasmCore({ wasmBytes });
    expect(() => core.call("wipe", {})).not.toThrow();
    core.wipe();
    expect(() => core.call("wipe", {})).toThrow(/wiped/i);
  });

  it("wipes wasm if load_ciphers throws after unlock", async () => {
    const fakeWasm = {
      call: vi.fn((op) => {
        if (op === "unlock") return { vault_id: "v1", epoch: 1 };
        if (op === "load_ciphers") throw new Error("boom");
        return {};
      }),
      wipe: vi.fn(),
    };
    const mgr = createStandaloneManager({
      loadWasm: async () => fakeWasm,
      fetchBundle: async () => ({
        vaultId: "11111111-1111-1111-1111-111111111111",
        slug: "personal",
        epoch: 1,
        recoveryKitJson: "{}",
        rkCanary: new Uint8Array([1]),
        ciphers: [],
      }),
    });
    await expect(
      mgr.handleAction("standalone.unlock", {
        provider: "github",
        repo: "esteban/vault",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "pw",
      })
    ).rejects.toThrow("boom");
    expect(fakeWasm.wipe).toHaveBeenCalledTimes(1);
    expect(mgr.status().unlocked).toBe(false);
  });

  it("cancels in-flight unlock when lockAndWipe runs concurrently", async () => {
    let resolveBundle;
    const fakeWasm = { call: vi.fn(), wipe: vi.fn() };
    const mgr = createStandaloneManager({
      loadWasm: async () => fakeWasm,
      fetchBundle: () =>
        new Promise((r) => {
          resolveBundle = r;
        }),
    });

    const unlockPromise = mgr.handleAction("standalone.unlock", {
      provider: "github",
      repo: "esteban/vault",
      phrase: "word ".repeat(24).trim(),
      masterPassword: "pw",
    });
    await mgr.lockAndWipe();
    resolveBundle({
      vaultId: "11111111-1111-1111-1111-111111111111",
      slug: "personal",
      epoch: 1,
      recoveryKitJson: "{}",
      rkCanary: new Uint8Array([1]),
      ciphers: [],
    });

    await expect(unlockPromise).rejects.toMatchObject({ code: "locked" });
    expect(mgr.status().unlocked).toBe(false);
  });

  it("locks and wipes when idle timeout expires", async () => {
    let clock = 1000;
    const fakeWasm = {
      call: vi.fn((op) => {
        if (op === "unlock") return { vault_id: "v1", epoch: 1 };
        if (op === "load_ciphers") return { loaded: 0, skipped: 0 };
        return {};
      }),
      wipe: vi.fn(),
    };
    const mgr = createStandaloneManager({
      loadWasm: async () => fakeWasm,
      fetchBundle: async () => ({
        vaultId: "11111111-1111-1111-1111-111111111111",
        slug: "personal",
        epoch: 1,
        recoveryKitJson: "{}",
        rkCanary: new Uint8Array([1]),
        ciphers: [],
      }),
      nowMs: () => clock,
      idleLockMs: 5000,
    });

    await mgr.handleAction("standalone.unlock", {
      provider: "github",
      repo: "esteban/vault",
      phrase: "word ".repeat(24).trim(),
      masterPassword: "pw",
    });
    clock += 6000;
    await expect(mgr.handleAction("bridge.match", { url: "https://github.com" })).rejects.toMatchObject({
      code: "locked",
    });
    expect(fakeWasm.wipe).toHaveBeenCalledTimes(1);
    expect(mgr.status().unlocked).toBe(false);
  });

  it("remembers encrypted vault blob and unlocks with master password only", async () => {
    const localStore = {};
    const prevLocal = globalThis.chrome?.storage?.local;
    globalThis.chrome = globalThis.chrome || {};
    globalThis.chrome.storage = globalThis.chrome.storage || {};
    globalThis.chrome.storage.local = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in localStore) out[k] = localStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(localStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete localStore[k];
        cb?.();
      },
    };

    try {
      const fakeWasm = {
        call: vi.fn((op) => {
          if (op === "unlock") return { vault_id: "v1", epoch: 1 };
          if (op === "load_ciphers") return { loaded: 2, skipped: 0 };
          if (op === "seal_local_vault") return { local_salt_b64: "c2FsdA==", nonce_b64: "bm9uY2U=", ct_b64: "Y2lwaGVydGV4dA==" };
          if (op === "open_local_vault") return { provider_token: "gho_tok", refresh_token: "" };
          if (op === "verify_unlocked_bundle") return { vault_id: "v1", epoch: 1 };
          return {};
        }),
        wipe: vi.fn(),
      };
      const mgr = createStandaloneManager({
        loadWasm: async () => fakeWasm,
        fetchBundle: async () => ({
          vaultId: "11111111-1111-1111-1111-111111111111",
          slug: "personal",
          epoch: 1,
          recoveryKitJson: "{}",
          rkCanary: new Uint8Array([1]),
          kdfParamsJson: '{"kdf":"argon2id"}',
          kekCanary: new Uint8Array([2]),
          ciphers: [],
        }),
      });

      await mgr.handleAction("standalone.unlock", {
        provider: "github",
        repo: "esteban/vault",
        token: "gho_tok",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "pw",
        rememberVault: true,
      });

      const saved = localStore.standaloneRememberedVaults;
      expect(saved).toBeTruthy();
      expect(saved.vaults).toHaveLength(1);
      expect(saved.vaults[0].ctB64).toBe("Y2lwaGVydGV4dA==");
      expect(JSON.stringify(saved)).not.toContain("gho_tok");
      expect(JSON.stringify(saved)).not.toContain("word word");
      expect(JSON.stringify(saved)).not.toContain("pw");

      await mgr.lockAndWipe();
      const statusRes = JSON.parse((await mgr.handleAction("standalone.status", {})).payload);
      expect(statusRes.unlocked).toBe(false);
      expect(statusRes.remembered.repo).toBe("esteban/vault");
      expect(statusRes.rememberedVaults).toHaveLength(1);

      const res = JSON.parse(
        (await mgr.handleAction("standalone.unlock_remembered", { masterPassword: "pw" })).payload
      );
      expect(res.unlocked).toBe(true);
      expect(res.loaded).toBe(2);

      await mgr.handleAction("standalone.forget", {});
      expect(localStore.standaloneRememberedVaults).toBeUndefined();
    } finally {
      if (prevLocal) globalThis.chrome.storage.local = prevLocal;
    }
  });

  it("supports multiple remembered vaults for shared browsers and targeted forget", async () => {
    const localStore = {};
    const prevLocal = globalThis.chrome?.storage?.local;
    globalThis.chrome = globalThis.chrome || {};
    globalThis.chrome.storage = globalThis.chrome.storage || {};
    globalThis.chrome.storage.local = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in localStore) out[k] = localStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(localStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete localStore[k];
        cb?.();
      },
    };

    try {
      const wasm = {
        call: (op, req) => {
          if (op === "seal_local_vault") {
            return { local_salt_b64: "salt", nonce_b64: "nonce", ct_b64: `ct_${req.repo}_${req.master_password}` };
          }
          if (op === "open_local_vault") {
            const expected = `ct_${req.repo}_${req.master_password}`;
            if (req.ct_b64 !== expected) throw new Error("wrong password");
            return { root_key_b64: "rk", provider_token: "tok", refresh_token: "" };
          }
          if (op === "load_ciphers") return { loaded: req.items.length, skipped: 0 };
          return { ok: true, vault_id: "v1", slug: req.repo, epoch: 1 };
        },
        wipe: vi.fn(),
      };

      const mgr = createStandaloneManager({
        loadWasm: async () => wasm,
        fetchBundle: async ({ repo }) => ({
          vaultId: repo,
          slug: repo.split("/")[1],
          epoch: 1,
          kdfParamsJson: "{}",
          recoveryKitJson: "{}",
          rkCanary: new Uint8Array([1]),
          kekCanary: new Uint8Array([2]),
          ciphers: [],
        }),
      });

      await mgr.handleAction("standalone.unlock", {
        provider: "github",
        repo: "alice/vault",
        token: "gho_alice",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "alice-pw",
        rememberVault: true,
      });
      await mgr.lockAndWipe();

      await mgr.handleAction("standalone.unlock", {
        provider: "gitlab",
        repo: "bob/vault",
        token: "glpat-bob",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "bob-pw",
        rememberVault: true,
      });
      await mgr.lockAndWipe();

      const st = JSON.parse((await mgr.handleAction("standalone.status", {})).payload);
      expect(st.rememberedVaults).toHaveLength(2);
      const aliceMeta = st.rememberedVaults.find((v) => v.repo === "alice/vault");
      const bobMeta = st.rememberedVaults.find((v) => v.repo === "bob/vault");
      expect(aliceMeta).toBeTruthy();
      expect(bobMeta).toBeTruthy();

      await expect(
        mgr.handleAction("standalone.unlock_remembered", {
          vaultId: aliceMeta.id,
          masterPassword: "bob-pw",
        })
      ).rejects.toThrow("wrong password");

      const aliceUnlock = JSON.parse(
        (
          await mgr.handleAction("standalone.unlock_remembered", {
            vaultId: aliceMeta.id,
            masterPassword: "alice-pw",
          })
        ).payload
      );
      expect(aliceUnlock.unlocked).toBe(true);
      expect(aliceUnlock.slug).toBe("vault");

      const forgetRes = JSON.parse(
        (await mgr.handleAction("standalone.forget", { vaultId: bobMeta.id })).payload
      );
      expect(forgetRes.forgotten).toBe(true);
      expect(forgetRes.rememberedVaults).toHaveLength(1);
      expect(forgetRes.rememberedVaults[0].repo).toBe("alice/vault");
    } finally {
      if (prevLocal) globalThis.chrome.storage.local = prevLocal;
    }
  });

  it("never stores masterPassword or recovery phrase in chrome.storage.session", async () => {
    const sessionStore = {};
    const localStore = {};
    const prevSession = globalThis.chrome?.storage?.session;
    const prevLocal = globalThis.chrome?.storage?.local;
    globalThis.chrome = globalThis.chrome || {};
    globalThis.chrome.storage = globalThis.chrome.storage || {};
    globalThis.chrome.storage.session = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in sessionStore) out[k] = sessionStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(sessionStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete sessionStore[k];
        cb?.();
      },
    };
    globalThis.chrome.storage.local = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in localStore) out[k] = localStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(localStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete localStore[k];
        cb?.();
      },
    };

    try {
      const fakeWasm = {
        call: vi.fn((op) => {
          if (op === "unlock") return { vault_id: "v1", epoch: 1 };
          if (op === "load_ciphers") return { loaded: 1, skipped: 0 };
          if (op === "seal_local_vault") {
            return { local_salt_b64: "c2FsdA==", nonce_b64: "bm9uY2U=", ct_b64: "Y3Q=" };
          }
          if (op === "open_local_vault") return { provider_token: "tok", refresh_token: "" };
          if (op === "verify_unlocked_bundle") return { vault_id: "v1", epoch: 1 };
          return {};
        }),
        wipe: vi.fn(),
      };
      const mgr = createStandaloneManager({
        loadWasm: async () => fakeWasm,
        fetchBundle: async () => ({
          vaultId: "11111111-1111-1111-1111-111111111111",
          slug: "personal",
          epoch: 1,
          recoveryKitJson: "{}",
          rkCanary: new Uint8Array([1]),
          kdfParamsJson: "{}",
          kekCanary: new Uint8Array([2]),
          ciphers: [],
        }),
      });

      await mgr.handleAction("standalone.unlock", {
        provider: "github",
        repo: "Alice/Vault",
        baseUrl: "https://api.github.com/",
        token: "gho_secret",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "super-secret-password",
        keepInSession: true,
        rememberVault: true,
      });

      expect(JSON.stringify(sessionStore)).not.toContain("super-secret-password");
      expect(JSON.stringify(sessionStore)).not.toContain("word word");
      expect(localStore.standaloneRememberedVaults.vaults[0].id).toBe(
        "github|alice/vault|https://api.github.com"
      );

      await mgr.lockAndWipe();
      await mgr.handleAction("standalone.unlock_remembered", {
        masterPassword: "super-secret-password",
        keepInSession: true,
      });
      expect(JSON.stringify(sessionStore)).not.toContain("super-secret-password");
    } finally {
      if (prevSession) globalThis.chrome.storage.session = prevSession;
      if (prevLocal) globalThis.chrome.storage.local = prevLocal;
    }
  });

  it("reseals rotated GitLab refresh token before fetching bundle and ignores 403", async () => {
    const localStore = {};
    const prevLocal = globalThis.chrome?.storage?.local;
    globalThis.chrome = globalThis.chrome || {};
    globalThis.chrome.storage = globalThis.chrome.storage || {};
    globalThis.chrome.storage.local = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in localStore) out[k] = localStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(localStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete localStore[k];
        cb?.();
      },
    };

    try {
      let fetchCalls = 0;
      const fakeWasm = {
        call: vi.fn((op, req) => {
          if (op === "unlock") return { vault_id: "v1", epoch: 1 };
          if (op === "load_ciphers") return { loaded: 0, skipped: 0 };
          if (op === "seal_local_vault") {
            return {
              local_salt_b64: "s1",
              nonce_b64: "n1",
              ct_b64: `sealed:${req.refresh_token}`,
            };
          }
          if (op === "open_local_vault") {
            return {
              provider_token: "old_tok",
              refresh_token: req.ct_b64.replace("sealed:", ""),
            };
          }
          return { vault_id: "v1", epoch: 1 };
        }),
        wipe: vi.fn(),
      };
      const refreshMock = vi.fn(async () => ({
        token: "new_tok",
        refreshToken: "rotated_ref_2",
      }));

      const mgr = createStandaloneManager({
        loadWasm: async () => fakeWasm,
        refreshTokenFn: refreshMock,
        fetchBundle: async () => {
          fetchCalls += 1;
          if (fetchCalls === 1) {
            return {
              vaultId: "11111111-1111-1111-1111-111111111111",
              slug: "gl",
              epoch: 1,
              recoveryKitJson: "{}",
              rkCanary: new Uint8Array([1]),
              kdfParamsJson: "{}",
              kekCanary: new Uint8Array([2]),
              ciphers: [],
            };
          }
          if (fetchCalls === 2) {
            const e = new Error("expired");
            e.code = "auth-failed";
            e.status = 401;
            throw e;
          }
          if (fetchCalls === 3) {
            throw new Error("transient network error");
          }
          const e = new Error("forbidden");
          e.code = "auth-failed";
          e.status = 403;
          throw e;
        },
      });

      await mgr.handleAction("standalone.unlock", {
        provider: "gitlab",
        repo: "bob/vault",
        token: "old_tok",
        refreshToken: "ref_1",
        phrase: "word ".repeat(24).trim(),
        masterPassword: "pw",
        rememberVault: true,
      });
      await mgr.lockAndWipe();

      // 401 triggers refresh -> reseal BEFORE fetchBundle -> even when fetchBundle fails,
      // the rotated refresh token is persisted in chrome.storage.local.
      await expect(
        mgr.handleAction("standalone.unlock_remembered", { masterPassword: "pw" })
      ).rejects.toThrow("transient network error");
      expect(refreshMock).toHaveBeenCalledTimes(1);
      expect(localStore.standaloneRememberedVaults.vaults[0].ctB64).toBe("sealed:rotated_ref_2");

      // 403 must NOT trigger refresh.
      await expect(
        mgr.handleAction("standalone.unlock_remembered", { masterPassword: "pw" })
      ).rejects.toThrow("forbidden");
      expect(refreshMock).toHaveBeenCalledTimes(1);
    } finally {
      if (prevLocal) globalThis.chrome.storage.local = prevLocal;
    }
  });

  it("requires both recovery phrase and master password for standalone.unlock", async () => {
    const mgr = createStandaloneManager({
      loadWasm: async () => ({ call: vi.fn(), wipe: vi.fn() }),
      fetchBundle: vi.fn(),
    });
    await expect(
      mgr.handleAction("standalone.unlock", {
        provider: "github",
        repo: "esteban/vault",
        phrase: "word ".repeat(24).trim(),
      })
    ).rejects.toMatchObject({ code: "invalid-config" });
  });

  it("caches standalone.list_repos across popup reopens and expires after TTL", async () => {
    const sessionStore = {};
    const prevSession = globalThis.chrome?.storage?.session;
    globalThis.chrome = globalThis.chrome || {};
    globalThis.chrome.storage = globalThis.chrome.storage || {};
    globalThis.chrome.storage.session = {
      get: (keys, cb) => {
        const out = {};
        for (const k of keys) if (k in sessionStore) out[k] = sessionStore[k];
        cb(out);
      },
      set: (obj, cb) => {
        Object.assign(sessionStore, obj);
        cb?.();
      },
      remove: (keys, cb) => {
        for (const k of keys) delete sessionStore[k];
        cb?.();
      },
    };

    try {
      let clock = 10_000;
      const listReposMock = vi.fn(async () => [
        { fullName: "esteban/baluard-vault", defaultBranch: "main", isPrivate: true, isVault: true },
      ]);

      const mgr1 = createStandaloneManager({
        listRepos: listReposMock,
        nowMs: () => clock,
      });

      const first = JSON.parse(
        (
          await mgr1.handleAction("standalone.list_repos", {
            provider: "github",
            token: "gho_abc",
            authType: "oauth",
          })
        ).payload
      );
      expect(first.repos).toHaveLength(1);
      expect(listReposMock).toHaveBeenCalledTimes(1);

      const mgr2 = createStandaloneManager({
        listRepos: listReposMock,
        nowMs: () => clock + 60_000,
      });
      const second = JSON.parse(
        (
          await mgr2.handleAction("standalone.list_repos", {
            provider: "github",
            token: "gho_abc",
            authType: "oauth",
          })
        ).payload
      );
      expect(second.cached).toBe(true);
      expect(second.repos).toEqual(first.repos);
      expect(listReposMock).toHaveBeenCalledTimes(1);

      clock += 6 * 60 * 1000;
      await mgr2.handleAction("standalone.list_repos", {
        provider: "github",
        token: "gho_abc",
        authType: "oauth",
      });
      expect(listReposMock).toHaveBeenCalledTimes(2);

      await mgr2.handleAction("standalone.device_cancel", {});
      await mgr2.handleAction("standalone.list_repos", {
        provider: "github",
        token: "gho_abc",
        authType: "oauth",
      });
      expect(listReposMock).toHaveBeenCalledTimes(3);
    } finally {
      if (prevSession) globalThis.chrome.storage.session = prevSession;
      else delete globalThis.chrome.storage.session;
    }
  });

  it("postGitHubMsgBusEntry refuses to create a rootless tree when refExists has no baseTreeSha", async () => {
    const { postGitHubMsgBusEntry } = await import("../src/git-provider.js");
    const fetchFn = vi.fn(async (url) => {
      if (url.endsWith("/git/blobs")) {
        return new Response(JSON.stringify({ sha: "blob1" }), { status: 201 });
      }
      if (url.includes("/git/ref/notes/baluard-msgs")) {
        return new Response(JSON.stringify({ object: { sha: "commit1" } }), { status: 200 });
      }
      if (url.includes("/git/commits/commit1")) {
        return new Response(null, { status: 404 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    await expect(
      postGitHubMsgBusEntry({
        repo: "owner/vault",
        token: "gho_test",
        entryPath: "msgs/access/1-a.json",
        entryJson: "{}",
        fetchFn,
      })
    ).rejects.toThrow(/commit tree/i);
  });

  it("pollGitHubAccessResponse walks msgs/access, ignores access.deny, and caches seenShas", async () => {
    const { pollGitHubAccessResponse } = await import("../src/git-provider.js");
    const denyJson = JSON.stringify({ type: "access.deny", body: { req_id: "req1", epoch: 1 } });
    const grantJson = JSON.stringify({ type: "access.grant", enc: "sealed_payload", body: { req_id: "req1", epoch: 1 } });
    let grantVisible = false;
    const blobFetches = [];
    const fetchFn = vi.fn(async (url) => {
      if (url.includes("/git/ref/notes/baluard-msgs")) {
        return new Response(JSON.stringify({ object: { sha: "c1" } }), { status: 200 });
      }
      if (url.includes("/git/commits/c1")) {
        return new Response(JSON.stringify({ tree: { sha: "t_root" } }), { status: 200 });
      }
      if (url.endsWith("/git/trees/t_root")) {
        return new Response(JSON.stringify({ tree: [{ path: "msgs", type: "tree", sha: "t_msgs" }] }), { status: 200 });
      }
      if (url.endsWith("/git/trees/t_msgs")) {
        return new Response(JSON.stringify({ tree: [{ path: "access", type: "tree", sha: "t_access" }] }), { status: 200 });
      }
      if (url.endsWith("/git/trees/t_access")) {
        const entries = [{ path: "100-deny.json", type: "blob", sha: "b_deny" }];
        if (grantVisible) entries.push({ path: "101-grant.json", type: "blob", sha: "b_grant" });
        return new Response(JSON.stringify({ tree: entries }), { status: 200 });
      }
      if (url.endsWith("/git/blobs/b_deny")) {
        blobFetches.push("b_deny");
        return new Response(denyJson, { status: 200 });
      }
      if (url.endsWith("/git/blobs/b_grant")) {
        blobFetches.push("b_grant");
        return new Response(grantJson, { status: 200 });
      }
      throw new Error(`unexpected fetch: ${url}`);
    });
    const seenShas = new Set();
    const first = await pollGitHubAccessResponse({
      repo: "owner/vault",
      token: "gho_test",
      reqId: "req1",
      seenShas,
      fetchFn,
    });
    expect(first).toBeNull();
    expect(blobFetches).toEqual(["b_deny"]);

    grantVisible = true;
    const second = await pollGitHubAccessResponse({
      repo: "owner/vault",
      token: "gho_test",
      reqId: "req1",
      seenShas,
      fetchFn,
    });
    expect(second).toEqual({ status: "granted", enc: "sealed_payload", epoch: 1, sha: "b_grant" });
    expect(blobFetches).toEqual(["b_deny", "b_grant"]);
  });
});
