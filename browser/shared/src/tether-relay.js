// Relay WebSocket client for the phone pairing ceremony (ADR 0114).
//
// The rendezvous relay is an opaque byte pipe: connect to
// wss://<relay>/p/<rid base64url>, then binary frames are forwarded
// verbatim. Drop, duplication, and reorder are tolerated by the
// protocol (each ceremony frame is validated by the Noise state, and
// the session phase carries its own transport counters), so this
// client adds no framing of its own — ordering is the WebSocket's
// FIFO per connection, which is all the ceremony needs.

export function ridUrlSegment(ridB64) {
  // The relay path wants base64url without padding; the wasm layer
  // hands the rid over as standard base64 (b64_encode in Rust).
  const b64 = String(ridB64).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(b64);
  let out = "";
  for (const byte of raw) out += String.fromCharCode(byte.charCodeAt(0));
  // eslint-disable-next-line no-useless-escape
  return btoa(out).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function relayUrlFor(base, ridB64) {
  const clean = String(base || "").trim().replace(/\/+$/, "");
  return `${clean}/p/${ridUrlSegment(ridB64)}`;
}

export function validRelayBase(url) {
  try {
    const text = String(url || "").trim();
    const u = new URL(text);
    // Mirror the Rust validate_relay_url: wss only, no userinfo, no
    // query or fragment (relayUrlFor appends /p/<rid> to the base),
    // sane port, length cap.
    return (
      u.protocol === "wss:" &&
      Boolean(u.hostname) &&
      !text.includes("@") &&
      !u.search &&
      !u.hash &&
      (u.port === "" || (Number(u.port) >= 1 && Number(u.port) <= 65535)) &&
      text.length <= 128
    );
  } catch {
    return false;
  }
}

export function parseRelayList(raw) {
  const list = String(raw || "")
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
    .filter(validRelayBase);
  return [...new Set(list)].slice(0, 3);
}

export class TetherRelay {
  constructor(url) {
    this.url = url;
    this.ws = null;
  }

  connect() {
    return new Promise((resolve, reject) => {
      let ws;
      try {
        ws = new WebSocket(this.url);
      } catch (e) {
        reject(e);
        return;
      }
      ws.binaryType = "arraybuffer";
      this.ws = ws;
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error("relay connection failed"));
      ws.onclose = () => {
        if (this.onclose) this.onclose();
      };
      ws.onmessage = (ev) => {
        if (this.onframe) this.onframe(new Uint8Array(ev.data));
      };
    });
  }

  send(bytes) {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("relay not open");
    }
    this.ws.send(bytes);
  }

  close() {
    if (this.ws) {
      this.onclose = null;
      this.onframe = null;
      try {
        this.ws.close();
      } catch {
        // already gone
      }
      this.ws = null;
    }
  }
}
