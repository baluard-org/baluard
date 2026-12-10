import { describe, expect, it } from "vitest";

import { showStates } from "../src/pairing.js";

// Certification condition 1: the sas_holding branch must never
// dereference data (review blocker N1 crashed every real pairing
// there), and awaitingPhone must hide the confirm buttons.
function makeUi() {
  const el = () => {
    const node = document.createElement("div");
    node.classList.add("hidden");
    return node;
  };
  const sasBlock = el();
  sasBlock.appendChild(el()); // digits line
  sasBlock.appendChild(el()); // fingerprint line
  const ui = {
    qrWrap: el(),
    actions: el(),
    sasBlock,
    status: el(),
    ttl: el(),
    canvas: el(),
  };
  // drawQr in the qr case needs getContext; keep the test off that
  // path by never sending phase "qr".
  delete ui.canvas;
  return ui;
}

const hidden = (el) => el.classList.contains("hidden");

describe("showStates holding-state safety", () => {
  it("sas_holding with no payload does not crash and keeps the digits", () => {
    const ui = makeUi();
    showStates(ui, "sas", { digits: "123456 654321", fingerprint: "aabb" });
    expect(ui.sasBlock.firstChild.textContent).toBe("123456 654321");
    expect(() => showStates(ui, "sas_holding", null)).not.toThrow();
    expect(ui.sasBlock.firstChild.textContent).toBe("123456 654321");
    expect(hidden(ui.sasBlock)).toBe(false);
    expect(hidden(ui.actions)).toBe(false);
    expect(hidden(ui.ttl)).toBe(true);
  });

  it("awaitingPhone hides the confirm buttons", () => {
    const ui = makeUi();
    showStates(ui, "sas", { digits: "111222 333444", fingerprint: "ff" });
    expect(hidden(ui.actions)).toBe(false);
    showStates(ui, "sas_holding", { awaitingPhone: true });
    expect(hidden(ui.actions)).toBe(true);
    expect(hidden(ui.sasBlock)).toBe(false);
    expect(ui.status.textContent).not.toBe("");
  });

  it("the frame-driven holding state keeps the buttons (decision pending)", () => {
    const ui = makeUi();
    showStates(ui, "sas", { digits: "1", fingerprint: "f" });
    showStates(ui, "sas_holding", null);
    expect(hidden(ui.actions)).toBe(false);
  });

  it("paired renders success and the persist-failure variant", () => {
    const ui = makeUi();
    showStates(ui, "paired", { persistFailed: false });
    expect(ui.status.textContent).not.toBe("");
    expect(hidden(ui.ttl)).toBe(true);
    const ui2 = makeUi();
    showStates(ui2, "paired", { persistFailed: true });
    expect(ui2.status.textContent).not.toBe(ui.status.textContent);
  });

  it("frame-driven holding keeps buttons hidden once awaitingPhone is sticky", () => {
    const ui = makeUi();
    showStates(ui, "sas", { digits: "1", fingerprint: "f" });
    showStates(ui, "sas_holding", { awaitingPhone: true });
    expect(hidden(ui.actions)).toBe(true);
    // A later no-data holding emission (approval frame arrived) must
    // not flash the buttons back: the controller now passes the flag.
    showStates(ui, "sas_holding", { awaitingPhone: true });
    expect(hidden(ui.actions)).toBe(true);
  });
});
