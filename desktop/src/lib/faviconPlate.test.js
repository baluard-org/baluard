// Plate decision: favicons whose mean luminance sits too close to the
// surface they render on get an opposite-tone plate; anything that already
// separates stays untouched. Transparent favicons fall through to null.

import { describe, it, expect } from "vitest";
import { faviconPlateDecision, hexLuma, plateForSource } from "./faviconPlate.js";

const DARK_BG = hexLuma("#0f2022"); // 0.107
const LIGHT_BG = hexLuma("#e6e9ef"); // 0.897

function rgba(pairs) {
  const out = new Uint8ClampedArray(pairs.length * 4);
  pairs.forEach(([r, g, b, a], i) => out.set([r, g, b, a], i * 4));
  return out;
}

describe("hexLuma", () => {
  it("parses six-digit hex and clamps to 0..1", () => {
    expect(hexLuma("#000000")).toBe(0);
    expect(hexLuma("#ffffff")).toBeCloseTo(1, 2);
    expect(hexLuma("#0f2022")).toBeGreaterThan(0);
    expect(hexLuma("#0f2022")).toBeLessThan(0.2);
  });

  it("rejects malformed values", () => {
    expect(hexLuma("rgb(1,2,3)")).toBeNull();
    expect(hexLuma("#fff")).toBeNull();
    expect(hexLuma("")).toBeNull();
    expect(hexLuma(undefined)).toBeNull();
  });
});

describe("faviconPlateDecision", () => {
  it("plates a dark icon light on the dark surface", () => {
    const dark = rgba([
      [16, 24, 26, 255],
      [20, 30, 32, 255],
    ]);
    expect(faviconPlateDecision(dark, DARK_BG)).toBe("light");
  });

  it("plates a light icon dark on the light surface", () => {
    const light = rgba([
      [250, 250, 250, 255],
      [245, 245, 245, 255],
    ]);
    expect(faviconPlateDecision(light, LIGHT_BG)).toBe("dark");
  });

  it("leaves icons that separate from the surface alone", () => {
    const bright = rgba([[29, 185, 84, 255]]); // Spotify green
    expect(faviconPlateDecision(bright, DARK_BG)).toBeNull();

    const darkOnLight = rgba([[10, 10, 10, 255]]);
    expect(faviconPlateDecision(darkOnLight, LIGHT_BG)).toBeNull();

    const mid = rgba([[128, 128, 128, 255]]);
    expect(faviconPlateDecision(mid, DARK_BG)).toBeNull();
    expect(faviconPlateDecision(mid, LIGHT_BG)).toBeNull();
  });

  it("plates exactly at the 0.3 threshold and skips just above it", () => {
    // luma 0.30: |0.30 - 0.107| < 0.3 -> plate fires
    const edge = rgba([[77, 77, 77, 255]]); // ~0.302
    expect(faviconPlateDecision(edge, DARK_BG)).toBe("light");
    // luma 0.45: |0.45 - 0.107| >= 0.3 -> no plate
    const above = rgba([[115, 115, 115, 255]]); // ~0.451
    expect(faviconPlateDecision(above, DARK_BG)).toBeNull();
  });

  it("ignores fully transparent icons", () => {
    const transparent = rgba([
      [0, 0, 0, 0],
      [255, 255, 255, 32],
    ]);
    expect(faviconPlateDecision(transparent, DARK_BG)).toBeNull();
  });

  it("weights antialiased edge pixels by alpha", () => {
    // Half-cover icon: mostly dark core with a faint light fringe must still
    // read as dark overall on the dark surface.
    const mostlyDark = rgba([
      [15, 25, 27, 255],
      [255, 255, 255, 80],
    ]);
    expect(faviconPlateDecision(mostlyDark, DARK_BG)).toBe("light");
  });
});

describe("plateForSource", () => {
  it("caches decisions, including null answers", async () => {
    let calls = 0;
    const decode = () => {
      calls += 1;
      return rgba([[10, 10, 10, 255]]);
    };
    const first = await plateForSource("src-a", 0.1, decode);
    const second = await plateForSource("src-a", 0.1, decode);
    expect(first).toBe("light");
    expect(second).toBe("light");
    expect(calls).toBe(1);

    let nullCalls = 0;
    const nullDecode = () => {
      nullCalls += 1;
      return rgba([[128, 128, 128, 255]]);
    };
    await plateForSource("src-b", 0.1, nullDecode);
    await plateForSource("src-b", 0.1, nullDecode);
    expect(nullCalls).toBe(1);
  });

  it("falls back to null when decoding throws", async () => {
    const boom = () => {
      throw new Error("decode failed");
    };
    expect(await plateForSource("src-c", 0.1, boom)).toBeNull();
  });
});
