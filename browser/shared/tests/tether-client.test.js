// Behavior tests for the pairing controller: positional frame protocol,
// held approval until the user confirms, session completion, TTL expiry,
// and generic failure routing.

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { createPairingController } from "../src/tether-client.js";

function b64(bytes) {
  return btoa(String.fromCharCode(...bytes));
}

function makeFakes() {
  const calls = [];
  const sent = [];
  const relay = {
    connect: vi.fn(async () => {}),
    send: vi.fn((bytes) => sent.push([...bytes])),
    close: vi.fn(),
    onframe: null,
    onclose: null,
  };
  const config = { ackB64: null, failOp: null, approvalHeld: false };
  const impl = {
    tether_pairing_begin: () => ({
      qr_b64: b64(new Uint8Array([0xa1, 0x02])),
      rid_b64: b64(new Uint8Array(16).fill(0x11)),
      relays: ["wss://r.example"],
    }),
    tether_on_msg1: () => ({ msg2_b64: b64(new Uint8Array([1, 2, 3])) }),
    tether_on_msg3: () => ({ ok: true }),
    tether_on_frame1: () => ({ digits: "123456 654321", fingerprint: "aabb" }),
    tether_on_user_confirmed: () => {
      config.userConfirmed = true;
      return { ack_b64: config.approvalHeld ? config.ackB64 : null };
    },
    tether_on_approval: () => {
      config.approvalHeld = true;
      // The real wasm holds the ack until the extension user confirms.
      return { ack_b64: config.userConfirmed ? config.ackB64 : null };
    },
    tether_session_init: () => ({ session_msg1_b64: b64(new Uint8Array([4, 5])) }),
    tether_session_recv: () => ({ ok: true }),
    tether_confirm_session: () => ({ ok: true }),
    tether_pins: () => ({
      pins: {
        state: "final",
        pairing_id_b64: b64(new Uint8Array(16).fill(0x22)),
        session_rid_b64: b64(new Uint8Array(16).fill(0x33)),
        phone_ident_b64: b64(new Uint8Array(32).fill(0x44)),
        phone_static_b64: b64(new Uint8Array(32).fill(0x55)),
      },
    }),
    tether_poll: () => ({ ok: true }),
  };
  const call = vi.fn(async (op, payload) => {
    calls.push(op);
    if (op === config.failOp) throw new Error("ceremony fault");
    if (!impl[op]) throw new Error(`unhandled op ${op}`);
    return impl[op](payload);
  });
  return { call, relay, sent, calls, config, impl };
}

function makeController(fakes, { now = () => 1000, onState, persist } = {}) {
  const states = [];
  const ctl = createPairingController({
    call: fakes.call,
    now,
    onState: (phase, data) => {
      states.push([phase, data]);
      onState?.(phase, data);
    },
    openRelay: () => fakes.relay,
    persist: persist ?? (async () => {}),
  });
  return { ctl, states };
}

function frame(bytes) {
  return new Uint8Array(bytes);
}

describe("pairing controller", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("fails fast with no relays", async () => {
    const fakes = makeFakes();
    const { ctl, states } = makeController(fakes);
    await ctl.start({ relays: [], identSeedB64: b64(new Uint8Array(32)) });
    expect(ctl.phase).toBe("failed");
    expect(states.at(-1)[0]).toBe("failed");
    expect(fakes.call).not.toHaveBeenCalled();
  });

  it("drives the happy path through the committed session", async () => {
    const fakes = makeFakes();
    fakes.config.ackB64 = b64(new Uint8Array([7, 7]));
    const persist = vi.fn(async () => {});
    const { ctl, states } = makeController(fakes, { persist });
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    expect(ctl.phase).toBe("qr");

    ctl.relay.onframe(frame([9, 0, 1]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("awaiting_msg3");
    expect(fakes.sent[0]).toEqual([1, 2, 3]);

    ctl.relay.onframe(frame([9, 0, 2]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("awaiting_frame1");

    ctl.relay.onframe(frame([9, 0, 3]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("sas");
    expect(states.at(-1)[1].digits).toBe("123456 654321");

    // Extension confirms before the phone's approval: ack is held.
    await ctl.confirmSas();
    expect(ctl.phase).toBe("sas_holding");

    // Phone approval arrives, releasing the held ack and starting the session.
    ctl.relay.onframe(frame([9, 0, 4]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("completing");
    // ack + session_msg1 went out over the relay, in order.
    expect(fakes.sent[1]).toEqual([7, 7]);
    expect(fakes.sent[2]).toEqual([4, 5]);

    // Phone's session answer completes the pairing and persists the pins.
    ctl.relay.onframe(frame([9, 0, 5]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("paired");
    expect(persist).toHaveBeenCalledWith(
      expect.objectContaining({
        relays: ["wss://r.example"],
        pins: expect.objectContaining({ state: "final" }),
      }),
    );
  });

  it("runs the session immediately when the approval arrived before the confirm", async () => {
    const fakes = makeFakes();
    fakes.config.ackB64 = b64(new Uint8Array([8, 8]));
    const { ctl } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    ctl.relay.onframe(frame([1]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([2]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([3]));
    await vi.advanceTimersByTimeAsync(0);

    // Phone user confirms first: the approval lands while the extension
    // user has not confirmed, so on_approval holds it.
    ctl.relay.onframe(frame([4]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("sas_holding");
    expect(fakes.sent.length).toBe(1); // only msg2 so far

    await ctl.confirmSas();
    expect(ctl.phase).toBe("completing");
    expect(fakes.sent[1]).toEqual([8, 8]);
    expect(fakes.sent[2]).toEqual([4, 5]);
  });

  it("expires via the poll timer without burning attempts past the deadline", async () => {
    let now = 1000;
    const fakes = makeFakes();
    const { ctl } = makeController(fakes, { now: () => now });
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    now = 1000 + 120_000 + 1;
    await vi.advanceTimersByTimeAsync(500);
    expect(ctl.phase).toBe("expired");
    expect(fakes.calls).not.toContain("tether_poll");
    // The relay socket was closed.
    expect(fakes.relay.close).toHaveBeenCalled();
  });

  it("routes any protocol fault into the generic failed state", async () => {
    const fakes = makeFakes();
    fakes.config.failOp = "tether_on_msg3";
    const { ctl } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    ctl.relay.onframe(frame([1]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("awaiting_msg3");
    ctl.relay.onframe(frame([2, 2]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("failed");
    expect(fakes.relay.close).toHaveBeenCalled();
  });

  it("stops driving frames after a terminal state", async () => {
    const fakes = makeFakes();
    const { ctl } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    const lateFrame = ctl.relay.onframe;
    ctl.deny();
    expect(ctl.phase).toBe("failed");
    const callCount = fakes.call.mock.calls.length;
    // A duplicated frame racing the teardown must not reach the ceremony.
    lateFrame(frame([1]));
    await vi.advanceTimersByTimeAsync(0);
    expect(fakes.call.mock.calls.length).toBe(callCount);
  });
  it("double confirm is single-flight and shows the holding state (B3)", async () => {
    const fakes = makeFakes();
    const { ctl, states } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    ctl.relay.onframe(frame([9, 0, 1]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([9, 0, 2]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([9, 0, 3]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("sas");

    // User confirms before the phone's approval frame arrives.
    await ctl.confirmSas();
    expect(ctl.phase).toBe("sas_holding");
    expect(states.at(-1)[0]).toBe("sas_holding");
    const confirmCalls = fakes.calls.filter((op) => op === "tether_on_user_confirmed").length;
    // A second click must not reach wasm again (the old bug killed
    // the pairing with Err(Phase) here).
    await ctl.confirmSas();
    await ctl.confirmSas();
    expect(fakes.calls.filter((op) => op === "tether_on_user_confirmed").length).toBe(confirmCalls);
    expect(ctl.phase).toBe("sas_holding");
    // The approval frame arriving later must not flash the buttons:
    // the frame-driven holding emission carries the sticky flag
    // (the old code emitted bare sas_holding and the UI showed the
    // buttons again for a tick).
    fakes.config.approvalHeld = true;
    fakes.config.ackB64 = b64(new Uint8Array([7, 7]));
    ctl.relay.onframe(frame([9, 0, 4]));
    await vi.advanceTimersByTimeAsync(0);
    const holdingStates = states.filter(([phase, data]) => phase === "sas_holding");
    expect(holdingStates.length).toBeGreaterThan(1);
    expect(holdingStates.at(-1)[1]).toEqual({ awaitingPhone: true });
    expect(ctl.phase).toBe("completing");
  });

  it("polls in every live phase, not just qr/sas/completing (R1)", async () => {
    const fakes = makeFakes();
    const { ctl } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    const pollsIn = async () => {
      const before = fakes.calls.filter((op) => op === "tether_poll").length;
      await vi.advanceTimersByTimeAsync(400);
      return fakes.calls.filter((op) => op === "tether_poll").length - before;
    };
    expect(await pollsIn()).toBeGreaterThan(0); // qr
    ctl.relay.onframe(frame([9, 0, 1]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("awaiting_msg3");
    expect(await pollsIn()).toBeGreaterThan(0); // intermediate phase
    ctl.relay.onframe(frame([9, 0, 2]));
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("awaiting_frame1");
    expect(await pollsIn()).toBeGreaterThan(0); // intermediate phase
  });

  it("a terminal state wins over late persist and relay close (R2/R9)", async () => {
    const fakes = makeFakes();
    fakes.config.ackB64 = b64(new Uint8Array(16).fill(0x66));
    const persisted = [];
    // The relay dies while completing is still in flight - the live
    // onclose handler runs BEFORE cleanup() can null it.
    fakes.impl.tether_session_recv = () => {
      fakes.relay.onclose?.();
      return { ok: true };
    };
    const { ctl, states } = makeController(fakes, {
      persist: async (rec) => persisted.push(rec),
    });
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    ctl.relay.onframe(frame([9, 0, 1]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([9, 0, 2]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([9, 0, 3]));
    await vi.advanceTimersByTimeAsync(0);
    await ctl.confirmSas();
    ctl.relay.onframe(frame([9, 0, 4])); // approval with ack
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([9, 0, 5])); // session msg2 -> session_recv fires the close
    await vi.advanceTimersByTimeAsync(0);
    await vi.advanceTimersByTimeAsync(0);

    // The close (not the session) decides the outcome.
    expect(ctl.phase).toBe("failed");
    expect(states.filter(([phase]) => phase === "paired").length).toBe(0);
    expect(persisted.length).toBe(0);
  });

  it("a persist failure surfaces instead of silently vanishing", async () => {
    const fakes = makeFakes();
    fakes.config.ackB64 = b64(new Uint8Array(16).fill(0x66));
    const boom = async () => {
      throw new Error("storage gone");
    };
    const { ctl, states } = makeController(fakes, { persist: boom });
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    for (const bytes of [[1], [2], [3]]) {
      ctl.relay.onframe(frame(bytes));
      await vi.advanceTimersByTimeAsync(0);
    }
    await ctl.confirmSas();
    ctl.relay.onframe(frame([4]));
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([5]));
    await vi.advanceTimersByTimeAsync(0);

    expect(ctl.phase).toBe("paired");
    const pairedState = states.find(([phase]) => phase === "paired");
    expect(pairedState[1].persistFailed).toBe(true);
    expect(fakes.calls).toContain("tether_finish");
  });

  it("releases the ceremony state with tether_finish on pairing (R4)", async () => {
    const fakes = makeFakes();
    fakes.config.ackB64 = b64(new Uint8Array(16).fill(0x66));
    const { ctl } = makeController(fakes);
    await ctl.start({ relays: ["wss://r.example"], identSeedB64: b64(new Uint8Array(32)) });
    for (const bytes of [[1], [2], [3]]) {
      ctl.relay.onframe(frame(bytes));
      await vi.advanceTimersByTimeAsync(0);
    }
    await ctl.confirmSas();
    ctl.relay.onframe(frame([4])); // approval with ack
    await vi.advanceTimersByTimeAsync(0);
    ctl.relay.onframe(frame([5])); // session msg2
    await vi.advanceTimersByTimeAsync(0);
    expect(ctl.phase).toBe("paired");
    expect(fakes.calls).toContain("tether_finish");
  });
});
