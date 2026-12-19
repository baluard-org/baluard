import { describe, expect, it } from "vitest";
import {
  runTetherPing,
  tetherStatusToI18nKey,
  recordUnreachable,
  shouldSuggestRepair,
  UNREACHABLE_REPAIR_WINDOW_MS,
} from "../src/tether-session.js";

// Stateful fake relay: hands frames to the client and records sends.
function fakeRelay(onSend) {
  const relay = {
    sent: [],
    onframe: null,
    onclose: null,
    connect: async () => {},
    close: () => {},
    send: (bytes) => {
      relay.sent.push(bytes);
      onSend?.(relay.sent.length);
    },
    deliver: (bytes) => relay.onframe?.(bytes),
  };
  return relay;
}

function b64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(s) {
  const raw = atob(s);
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}

const PINS = {
  state: "final",
  pairing_id_b64: "AAAAAAAAAAAAAAAAAAAAAA",
  session_rid_b64: "AAAAAAAAAAAAAAAAAAAAAA",
  phone_ident_b64: b64(new Uint8Array(32)),
  phone_static_b64: b64(new Uint8Array(32)),
};

const RELAYS = ["wss://relay.example.invalid"];

describe("runTetherPing", () => {
  it("completes handshake, signs frame 1, pings, and reports the pong", async () => {
    // The simulated phone answers positionally: msg2 after msg1, pong
    // after the signed device-auth frame 1 plus the ping.
    const MSG2 = new Uint8Array([4, 5, 6]);
    const PONGFRAME = new Uint8Array([7, 8]);
    let relay = null;
    relay = fakeRelay((n) => {
      if (n === 1) setTimeout(() => relay.deliver(MSG2), 5);
      if (n === 2) setTimeout(() => relay.deliver(PONGFRAME), 5);
    });
    let sealCount = 0;
    let frame1Count = 0;
    const call = async (op, payload) => {
      if (op === "tether_session_init_pins") {
        expect(payload.pins.pairing_id_b64).toBe(PINS.pairing_id_b64);
        return { session_msg1_b64: b64(new Uint8Array([1, 2, 3])) };
      }
      if (op === "tether_session_recv") return { ok: true };
      if (op === "tether_session_frame1") {
        frame1Count += 1;
        expect(payload.ident_seed_b64).toBe("c2VlZA==");
        return { frame_b64: b64(new Uint8Array([8])) };
      }
      if (op === "tether_session_seal") {
        sealCount += 1;
        const plain = JSON.parse(new TextDecoder().decode(unb64(payload.plaintext_b64)));
        expect(plain.t).toBe("ping");
        return { frame_b64: b64(new Uint8Array([9])) };
      }
      if (op === "tether_session_open") {
        const pong = JSON.stringify({ t: "pong", ts: 123 });
        return { plaintext_b64: b64(new TextEncoder().encode(pong)) };
      }
      throw new Error("unexpected op " + op);
    };

    const result = await runTetherPing({
      call,
      now: () => 1_000,
      pins: PINS,
      relays: RELAYS,
      openRelay: () => relay,
      identSeedB64: "c2VlZA==",
      frameTimeoutMs: 1_000,
    });
    expect(result.pong.t).toBe("pong");
    expect(frame1Count).toBe(1);
    expect(sealCount).toBe(1);
    // msg1, the signed device-auth frame, then the sealed ping went
    // out over the relay, in order.
    expect(relay.sent.length).toBe(3);
    expect(unb64(b64(relay.sent[0]))).toEqual(new Uint8Array([1, 2, 3]));
    expect(relay.sent[1]).toEqual(new Uint8Array([8]));
    expect(relay.sent[2]).toEqual(new Uint8Array([9]));
  });

  it("refuses to run without the pairing identity seed", async () => {
    const relay = fakeRelay((n) => {
      if (n === 1) setTimeout(() => relay.deliver(new Uint8Array([4])), 5);
    });
    await expect(
      runTetherPing({
        call: async (op) => {
          if (op === "tether_session_init_pins") return { session_msg1_b64: b64(new Uint8Array([1])) };
          if (op === "tether_session_recv") return { ok: true };
          throw new Error("unexpected " + op);
        },
        now: () => 0,
        pins: PINS,
        relays: RELAYS,
        openRelay: () => relay,
      }),
    ).rejects.toThrow("failed");
  });

  it("rejects expired pins and empty relays without touching the relay", async () => {
    const relay = fakeRelay();
    await expect(
      runTetherPing({
        call: async () => {
          throw new Error("must not call");
        },
        now: () => 0,
        pins: { ...PINS, state: "expired" },
        relays: RELAYS,
        openRelay: () => relay,
      }),
    ).rejects.toThrow("expired");
    await expect(
      runTetherPing({
        call: async () => {
          throw new Error("must not call");
        },
        now: () => 0,
        pins: PINS,
        relays: [],
        openRelay: () => relay,
      }),
    ).rejects.toThrow("failed");
    expect(relay.sent.length).toBe(0);
  });

  it("fails when the phone never answers", async () => {
    const relay = fakeRelay(null);
    await expect(
      runTetherPing({
        call: async (op) => {
          if (op === "tether_session_init_pins") return { session_msg1_b64: b64(new Uint8Array([1])) };
          throw new Error("unexpected " + op);
        },
        now: () => 0,
        pins: PINS,
        relays: RELAYS,
        openRelay: () => relay,
        frameTimeoutMs: 50,
      }),
    ).rejects.toThrow();
    expect(relay.sent.length).toBe(1);
  });
});

describe("tetherStatusToI18nKey", () => {
  it("maps every closed RequestStatus wire value and falls back to unreachable", () => {
    expect(tetherStatusToI18nKey("ok")).toBe("tetherStatus_ok");
    expect(tetherStatusToI18nKey("pending")).toBe("tetherStatus_pending");
    expect(tetherStatusToI18nKey("denied")).toBe("tetherStatus_denied");
    expect(tetherStatusToI18nKey("expired")).toBe("tetherStatus_expired");
    expect(tetherStatusToI18nKey("blocked")).toBe("tetherStatus_blocked");
    expect(tetherStatusToI18nKey("throttled")).toBe("tetherStatus_throttled");
    expect(tetherStatusToI18nKey("locked")).toBe("tetherStatus_locked");
    expect(tetherStatusToI18nKey("bad")).toBe("tetherStatus_bad");
    expect(tetherStatusToI18nKey("unknown")).toBe("tetherStatus_unreachable");
    expect(tetherStatusToI18nKey(null)).toBe("tetherStatus_unreachable");
  });
});

describe("unreachable repair threshold", () => {
  it("suggests re-pair only after 3+ unreachable results spanning >= 10 minutes", () => {
    let stamps = [];
    stamps = recordUnreachable(stamps, 1_000);
    expect(shouldSuggestRepair(stamps, 1_000)).toBe(false);
    stamps = recordUnreachable(stamps, 60_000);
    expect(shouldSuggestRepair(stamps, 60_000)).toBe(false);
    stamps = recordUnreachable(stamps, 120_000);
    // 3 unreachable results, but only 2 minutes elapsed -> false.
    expect(shouldSuggestRepair(stamps, 120_000)).toBe(false);
    // At 10 minutes from first unreachable -> true.
    expect(shouldSuggestRepair(stamps, 1_000 + UNREACHABLE_REPAIR_WINDOW_MS)).toBe(true);
  });
});
