// Wiring test for the contrast plate: the decision function is covered by
// faviconPlate.test.js; this covers the component glue (effect -> inline
// style) with the decision stubbed, which jsdom cannot compute (no canvas).
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, cleanup } from "@solidjs/testing-library";

const plateResult = vi.fn();

vi.mock("../lib/faviconPlate.js", async (importOriginal) => {
  const actual = await importOriginal();
  return {
    ...actual,
    plateForSource: async (src) => {
      plateResult(src);
      return src.includes("dark") ? "light" : null;
    },
  };
});

vi.mock("../i18n", () => ({ useI18n: () => ({ t: (k) => k }) }));

import CipherAvatar from "./CipherAvatar.jsx";

const FAV = { data: "aQ==", mime: "image/png" };

describe("CipherAvatar plate wiring", () => {
  beforeEach(() => {
    plateResult.mockClear();
  });
  afterEach(() => cleanup());

  it("renders the inset plate tile when the decision says light", async () => {
    const { container } = render(() => (
      <CipherAvatar name="Githuby" favicon={{ ...FAV, data: "dark-" + FAV.data }} />
    ));
    await vi.waitFor(() => {
      expect(plateResult).toHaveBeenCalled();
      const plate = container.querySelector("div.absolute");
      expect(plate).not.toBeNull();
      expect(plate.style.background).toContain("237, 237, 238");
    });
    // the plate is a child tile; the container keeps its own chip background
    expect(container.firstElementChild.style.background).toBe("");
  });

  it("renders no plate tile when the decision is null", async () => {
    const { container } = render(() => <CipherAvatar name="Greeny" favicon={FAV} />);
    await vi.waitFor(() => {
      expect(plateResult).toHaveBeenCalled();
    });
    expect(container.querySelector("div.absolute")).toBeNull();
  });
});
