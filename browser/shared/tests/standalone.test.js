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
    });
    clock += 6000;
    await expect(mgr.handleAction("bridge.match", { url: "https://github.com" })).rejects.toMatchObject({
      code: "locked",
    });
    expect(fakeWasm.wipe).toHaveBeenCalledTimes(1);
    expect(mgr.status().unlocked).toBe(false);
  });
});
