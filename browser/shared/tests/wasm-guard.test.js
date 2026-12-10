import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { loadWasmCore } from "../src/wasm-core.js";

// The smoke flow (relay-smoke.mjs) builds a feature-enabled wasm that
// accepts ws:// relays; committing it would break the production
// wss-only invariant. This test drives the REAL tracked wasm through
// the real loader: a ws:// relay must be refused, a wss:// relay
// accepted (positive control proving the harness actually runs).
//
// @vitest-environment node
describe("production wasm guard", () => {
  it("tracked wasm rejects ws:// relays and accepts wss://", async () => {
    // process.cwd() is browser/shared under vitest.
    const path = join(process.cwd(), "wasm", "baluard_browser_wasm.wasm");
    const wasm = await loadWasmCore({ wasmBytes: readFileSync(path) });
    const b64 = (u8) => Buffer.from(u8).toString("base64");

    const begin = async (relays) =>
      wasm.call("tether_pairing_begin", {
        relays,
        ident_seed_b64: b64(new Uint8Array(32)),
        now_ms: Date.now(),
      });

    // Positive control: the op works end to end on this binary.
    const ok = await begin(["wss://relay.example.invalid"]);
    expect(ok.qr_b64).toBeTruthy();

    // Production invariant: ws:// is refused at the QR encoder.
    await expect(begin(["ws://127.0.0.1:6099"])).rejects.toThrow();
  });
});
