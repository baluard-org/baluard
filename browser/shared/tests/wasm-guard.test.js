import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// The smoke flow (relay-smoke.mjs) builds a feature-enabled wasm that
// accepts ws:// relays; committing it would break the production
// wss-only invariant. This test fails the suite when the tracked wasm
// binary carries the smoke feature's accept-ws path.
describe("production wasm guard", () => {
  it("tracked wasm does not contain the smoke-ws relay scheme", () => {
    // process.cwd() is browser/shared under vitest (jsdom URLs would
    // break fileURLToPath on import.meta.url).
    const path = join(process.cwd(), "wasm", "baluard_browser_wasm.wasm");
    const bytes = readFileSync(path);
    const needle = Buffer.from("ws://", "latin1");
    let hit = -1;
    for (let i = 0; i + needle.length <= bytes.length; i++) {
      if (bytes[i] === needle[0] && bytes.compare(needle, 0, needle.length, i, i + needle.length) === 0) {
        hit = i;
        break;
      }
    }
    expect(hit, "tracked wasm contains 'ws://' - the smoke build was committed; rebuild with the production (featureless) wasm").toBe(-1);
  });
});
