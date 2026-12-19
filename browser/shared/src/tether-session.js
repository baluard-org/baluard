// Post-pairing NK session client. Runs anywhere with the persisted
// pins (popup, background): rebuilds the initiator from pins alone,
// answers the handshake over the relay room named by the session rid,
// and exchanges one ping/pong to prove the channel end to end.

import { relayUrlFor, ridUrlSegment } from "./tether-relay.js";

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

const FRAME_TIMEOUT_MS = 10_000;
export const UNREACHABLE_REPAIR_COUNT = 3;
export const UNREACHABLE_REPAIR_WINDOW_MS = 10 * 60 * 1000;

const TETHER_STATUS_I18N_MAP = Object.freeze({
  ok: "tetherStatus_ok",
  pending: "tetherStatus_pending",
  denied: "tetherStatus_denied",
  expired: "tetherStatus_expired",
  blocked: "tetherStatus_blocked",
  throttled: "tetherStatus_throttled",
  locked: "tetherStatus_locked",
  bad: "tetherStatus_bad",
});

/**
 * Maps a closed `RequestStatus` wire value (`st`) to its i18n key.
 * Unknown or missing status falls back to `tetherStatus_unreachable`.
 */
export function tetherStatusToI18nKey(st) {
  if (typeof st === "string" && Object.hasOwn(TETHER_STATUS_I18N_MAP, st)) {
    return TETHER_STATUS_I18N_MAP[st];
  }
  return "tetherStatus_unreachable";
}

/**
 * Records an unreachable phone attempt timestamp (bounded to 16 entries).
 */
export function recordUnreachable(stamps, nowMs) {
  const next = Array.isArray(stamps) ? stamps.filter((n) => Number.isFinite(n)) : [];
  next.push(nowMs);
  return next.slice(-16);
}

/**
 * Returns true after >= 3 unreachable results spanning at least 10 minutes
 * (ADR 0114 decision 5b D).
 */
export function shouldSuggestRepair(stamps, nowMs) {
  if (!Array.isArray(stamps) || stamps.length < UNREACHABLE_REPAIR_COUNT) {
    return false;
  }
  const first = stamps[0];
  return Number.isFinite(first) && nowMs - first >= UNREACHABLE_REPAIR_WINDOW_MS;
}

/**
 * Drives one ping/pong session against the paired phone.
 * `pins` is the persisted tetherPairing.pins record (state, pairing_id_b64,
 * session_rid_b64, phone_ident_b64, phone_static_b64); `relays` is the
 * configured relay URL list; `openRelay(url)` returns a TetherRelay-shaped
 * client; `call(op, payload)` is the wasm bridge; `identSeedB64` is the
 * pairing identity seed whose signature the phone requires on session
 * frame 1 (ADR 0114 item 3) before any application frame.
 * Resolves `{ rttMs, pong }` or throws Error("failed").
 */
export async function runTetherPing({ call, now, pins, relays, openRelay, identSeedB64, frameTimeoutMs = FRAME_TIMEOUT_MS }) {
  if (!pins || !Array.isArray(relays) || relays.length === 0) {
    throw new Error("failed");
  }
  if (pins.state === "expired") {
    throw new Error("expired");
  }
  const t0 = now();
  const relay = openRelay(relayUrlFor(relays[0], ridUrlSegment(pins.session_rid_b64)));
  let phase = "handshake";
  let pong = null;
  let settle = null;
  const waiter = new Promise((resolve) => {
    settle = resolve;
  });
  const timeout = setTimeout(() => settle?.({ timeout: true }), frameTimeoutMs);

  relay.onframe = async (bytes) => {
    try {
      const b64 = bytesToB64(bytes);
      if (phase === "handshake") {
        phase = "session";
        await call("tether_session_recv", { msg_b64: b64 });
        // Mandatory device-auth frame 1; the phone refuses every
        // application frame until it lands.
        if (!identSeedB64) throw new Error("failed");
        const auth = await call("tether_session_frame1", {
          ident_seed_b64: identSeedB64,
        });
        relay.send(b64ToBytes(auth.frame_b64));
        const ping = await call("tether_session_seal", {
          plaintext_b64: bytesToB64(new TextEncoder().encode(JSON.stringify({ t: "ping", ts: now() }))),
        });
        relay.send(b64ToBytes(ping.frame_b64));
      } else if (phase === "session") {
        const opened = await call("tether_session_open", { frame_b64: b64 });
        const raw = b64ToBytes(opened.plaintext_b64);
        const msg = JSON.parse(new TextDecoder().decode(raw));
        if (msg && msg.t === "pong") {
          pong = msg;
          settle?.({ pong });
        }
      }
    } catch {
      settle?.({ error: true });
    }
  };
  relay.onclose = () => settle?.({ closed: true });

  try {
    await relay.connect();
    const init = await call("tether_session_init_pins", { pins, now_ms: now() });
    relay.send(b64ToBytes(init.session_msg1_b64));
    const done = await waiter;
    if (!pong) throw new Error(done && done.expired ? "expired" : "failed");
    return { rttMs: now() - t0, pong };
  } finally {
    clearTimeout(timeout);
    relay.onframe = null;
    relay.onclose = null;
    try {
      relay.close();
    } catch {}
  }
}
