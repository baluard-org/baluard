// Pairing ceremony controller for the dedicated extension tab.
//
// DOM-free on purpose: the page (pairing.js) renders, this module
// drives the ExtensionPairing ops over the wasm bridge and the relay
// WebSocket. Frame types are positional — the phone speaks msg1,
// msg3, frame1, approval, then answers the session handshake — and
// every protocol fault collapses into the generic `failed` state,
// which is what the wire shows too (single pairing_failed close).

const POLL_MS = 400;
const CEREMONY_TTL_MS = 120_000;

function b64ToBytes(b64) {
  const raw = atob(String(b64));
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function createPairingController({
  call,
  now,
  onState,
  openRelay,
  persist,
}) {
  const ctx = {
    call,
    now,
    onState,
    openRelay,
    persist,
    relay: null,
    pollTimer: null,
    phase: "idle",
    expired: false,
    heldApproval: null, // b64 approval awaiting the user's SAS confirm
    ridB64: null,
    frameChain: null,
  };

  function setState(phase, data = null) {
    ctx.phase = phase;
    ctx.onState(phase, data);
  }

  function fail() {
    cleanup();
    setState("failed");
  }

  function cleanup() {
    if (ctx.pollTimer) {
      clearInterval(ctx.pollTimer);
      ctx.pollTimer = null;
    }
    if (ctx.relay) {
      ctx.relay.onframe = null;
      ctx.relay.onclose = null;
      ctx.relay.close();
      ctx.relay = null;
    }
    ctx.frameChain = null;
  }

  async function tickPoll() {
    if (ctx.phase !== "qr" && ctx.phase !== "sas" && ctx.phase !== "completing") {
      return;
    }
    const t = ctx.now();
    if (t >= ctx.deadlineMs) {
      ctx.expired = true;
      cleanup();
      setState("expired");
      return;
    }
    try {
      await ctx.call("tether_poll", { now_ms: t });
    } catch {
      fail();
    }
  }

  async function sendAckAndRunSession(ackB64) {
    if (!ackB64) return;
    try {
      ctx.relay.send(b64ToBytes(ackB64));
      const init = await ctx.call("tether_session_init", { now_ms: ctx.now() });
      ctx.relay.send(b64ToBytes(init.session_msg1_b64));
      setState("completing");
    } catch {
      fail();
    }
  }

  async function onFrame(bytes) {
    if (ctx.phase === "paired" || ctx.phase === "failed" || ctx.phase === "expired") {
      return;
    }
    const b64 = bytesToB64(bytes);
    const t = ctx.now();
    try {
      switch (ctx.phase) {
        case "qr": {
          const res = await ctx.call("tether_on_msg1", { msg1_b64: b64, now_ms: t });
          ctx.relay.send(b64ToBytes(res.msg2_b64));
          ctx.phase = "awaiting_msg3";
          break;
        }
        case "awaiting_msg3": {
          await ctx.call("tether_on_msg3", { msg3_b64: b64, now_ms: t });
          ctx.phase = "awaiting_frame1";
          break;
        }
        case "awaiting_frame1": {
          const res = await ctx.call("tether_on_frame1", { frame1_b64: b64, now_ms: t });
          setState("sas", { digits: res.digits, fingerprint: res.fingerprint });
          break;
        }
        case "sas":
        case "sas_holding": {
          ctx.phase = "sas_holding";
          const res = await ctx.call("tether_on_approval", { approval_b64: b64, now_ms: t });
          if (res.ack_b64) {
            await sendAckAndRunSession(res.ack_b64);
          } else {
            ctx.heldApproval = true;
          }
          break;
        }
        case "completing": {
          await ctx.call("tether_session_recv", { msg_b64: b64 });
          await ctx.call("tether_confirm_session", { now_ms: ctx.now() });
          const pinsRes = await ctx.call("tether_pins", { now_ms: ctx.now() });
          const pins = pinsRes && pinsRes.pins ? pinsRes.pins : null;
          if (pins && ctx.persist) {
            await ctx.persist({ pins, relays: ctx.relays, pairedAt: ctx.now() });
          }
          cleanup();
          setState("paired", { pins });
          break;
        }
        default:
          break;
      }
    } catch {
      fail();
    }
  }

  return {
    get phase() {
      return ctx.phase;
    },
    get relay() {
      return ctx.relay;
    },
    async start({ relays, identSeedB64 }) {
      if (!relays || relays.length === 0) {
        setState("failed");
        return;
      }
      ctx.relays = relays;
      ctx.deadlineMs = ctx.now() + CEREMONY_TTL_MS;
      try {
        const res = await ctx.call("tether_pairing_begin", {
          relays,
          ident_seed_b64: identSeedB64,
          now_ms: ctx.now(),
        });
        ctx.ridB64 = res.rid_b64;
        const url = openRelay(res.relays[0], res.rid_b64);
        ctx.relay = url;
        // Frames serialize: the phone speaks msg3 and frame1
        // back-to-back, and two overlapping ceremony ops race the same
        // phase (a real fault the relay smoke caught).
        ctx.relay.onframe = (bytes) => {
          ctx.frameChain = (ctx.frameChain ?? Promise.resolve()).then(() =>
            onFrame(bytes),
          );
        };
        ctx.relay.onclose = () => {
          if (ctx.phase !== "paired" && ctx.phase !== "failed" && !ctx.expired) {
            fail();
          }
        };
        await ctx.relay.connect();
        setState("qr", {
          qrB64: res.qr_b64,
          ridB64: res.rid_b64,
          relay: res.relays[0],
          deadlineMs: ctx.deadlineMs,
        });
        ctx.pollTimer = setInterval(() => void tickPoll(), POLL_MS);
      } catch {
        fail();
      }
    },
    async confirmSas() {
      if (ctx.phase !== "sas" && ctx.phase !== "sas_holding") return;
      try {
        const res = await ctx.call("tether_on_user_confirmed", { now_ms: ctx.now() });
        if (res.ack_b64) {
          ctx.phase = ctx.heldApproval ? ctx.phase : "sas_holding";
          await sendAckAndRunSession(res.ack_b64);
        } else {
          ctx.phase = "sas_holding";
        }
      } catch {
        fail();
      }
    },
    deny() {
      // Denial is silence: never ack, let the TTL expire on both sides.
      cleanup();
      setState("failed");
    },
    dispose() {
      cleanup();
    },
  };
}
