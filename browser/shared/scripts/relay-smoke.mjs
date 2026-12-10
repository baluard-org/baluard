// Relay smoke: the full extension stack (real wasm, real relay client,
// real pairing controller) against a real baluard-relay and the Rust
// phone-sim. The real-device half of the smoke swaps phone-sim for the
// Android app.
//
// Usage: node scripts/relay-smoke.mjs [--relay-bin PATH] [--phone-bin PATH]
// Prereqs: cargo build -p baluard-cli -p baluard-tether-smoke and a
//   fresh wasm copied to wasm/baluard_browser_wasm.wasm.

import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { connect } from "node:net";
import { loadWasmCore } from "../src/wasm-core.js";
import { TetherRelay, relayUrlFor } from "../src/tether-relay.js";
import { createPairingController } from "../src/tether-client.js";
import { runTetherPing } from "../src/tether-session.js";

function arg(name, fallback) {
  const i = process.argv.indexOf(name);
  return i > -1 ? process.argv[i + 1] : fallback;
}

const ROOT = resolve(import.meta.dirname, "../../..");
const RELAY_BIN = arg("--relay-bin", join(ROOT, "target/debug/baluard"));
const PHONE_BIN = arg("--phone-bin", join(ROOT, "target/debug/phone-sim"));
const WASM_PATH = resolve(import.meta.dirname, "../wasm/baluard_browser_wasm.wasm");
const RELAY_PORT = 6099;
const RELAY_WS = `ws://127.0.0.1:${RELAY_PORT}`;

function waitPort(port, tries = 100) {
  return new Promise((res, rej) => {
    const probe = (n) => {
      const sock = connect(port, "127.0.0.1");
      sock.once("connect", () => {
        sock.destroy();
        res();
      });
      sock.once("error", () => {
        sock.destroy();
        if (n <= 0) rej(new Error("relay never came up"));
        else setTimeout(() => probe(n - 1), 100);
      });
    };
    probe(tries);
  });
}

function waitExit(child, ms) {
  return new Promise((res) => {
    const t = setTimeout(() => res(-1), ms);
    child.once("exit", (code) => {
      clearTimeout(t);
      res(code);
    });
  });
}

const b64 = (u8) => Buffer.from(u8).toString("base64");
const ridToB64url = (hex) => Buffer.from(hex, "hex").toString("base64url");

function pairThroughRelay(call, relays, identSeedB64) {
  // Drive the real controller. close() is a no-op shim so the
  // ceremony socket stays open for the in-session frame exchange the
  // popup ping skips.
  let pins = null;
  let failure = null;
  let relay = null;
  let qrB64 = null;
  let ridB64 = null;
  const controller = createPairingController({
    call,
    now: () => Date.now(),
    persist: async (record) => {
      pins = record;
    },
    openRelay: (base, ridB64) => {
      relay = new TetherRelay(relayUrlFor(base, ridB64));
      // Keep the ceremony socket alive past "paired" so phase B can
      // exchange one session frame before the room dies.
      const realClose = relay.close.bind(relay);
      relay.close = () => {};
      relay._realClose = realClose;
      return relay;
    },
    onState: (phase, data) => {
      if (phase === "sas") {
        console.log("[smoke] SAS:", data.digits);
        setTimeout(() => void controller.confirmSas(), 20);
      }
      if (phase === "failed") failure = "controller failed";
      if (phase === "expired") failure = "controller expired";
      if (phase === "paired") console.log("[smoke] extension paired");
      if (phase === "qr") {
        qrB64 = data.qrB64;
        ridB64 = data.ridB64;
      }
    },
  });
  const started = controller.start({ relays, identSeedB64 });
  const completion = started.then(async () => {
    const deadline = Date.now() + 30_000;
    while (!pins && !failure && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    if (!pins) throw new Error(failure || "pairing never completed");
    return { pins, relay };
  });
  // Return as soon as the extension is connected (creator in the
  // room) and its QR is known; the caller spawns the phone against
  // THIS ceremony's QR after started resolves.
  return {
    started: started.then(() => ({ qrB64, ridB64 })),
    completion,
  };
}

async function main() {
  console.log("[smoke] starting relay at", RELAY_WS);
  const relayProc = spawn(RELAY_BIN, ["relay", "--listen", `127.0.0.1:${RELAY_PORT}`]);
  relayProc.stderr.on("data", (d) => process.stderr.write(`[relay] ${d}`));
  try {
    await waitPort(RELAY_PORT);

    const wasmBytes = readFileSync(WASM_PATH);
    const wasm = await loadWasmCore({ wasmBytes });
    let opError = null;
    const call = async (op, payload) => {
      try {
        return await wasm.call(op, payload);
      } catch (e) {
        opError = `${op}: ${e.message}`;
        console.log("[smoke] op failed:", op, e.message);
        throw e;
      }
    };
    // Sanity probe: the smoke wasm carries the smoke-ws feature (ws://
    // QR relays for the TLS-less local relay); production builds
    // reject ws and this script cannot run.
    try {
      // A fresh wasm state has no pairing, so only begin is a valid
      // probe (finish would refuse with a phase error).
      await call("tether_pairing_begin", {
        relays: [RELAY_WS],
        ident_seed_b64: b64(new Uint8Array(32)),
        now_ms: Date.now(),
      });
    } catch {
      console.error(
        `[smoke] The wasm at browser/shared/wasm/ rejects ws:// relays.\n` +
          `Rebuild the smoke wasm first, run the smoke, then restore the production wasm:\n` +
          `  PATH="$HOME/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin:$PATH" \\\n` +
          `    cargo build --release --target wasm32-unknown-unknown -p baluard-browser-wasm --features smoke-ws\n` +
          `  cp target/wasm32-unknown-unknown/release/baluard_browser_wasm.wasm browser/shared/wasm/\n`,
      );
      process.exit(2);
    }

    const identSeed = crypto.getRandomValues(new Uint8Array(32));
    const identSeedB64 = b64(identSeed);
    const relays = [RELAY_WS];

    // Phase A: full pairing ceremony over the live relay. The
    // controller runs its own begin (the QR's rid is the room).
    const { started, completion } = pairThroughRelay(call, relays, identSeedB64);
    const { qrB64, ridB64 } = await started;
    const qrBytes = Buffer.from(qrB64, "base64");
    console.log("[smoke] QR bytes:", qrBytes.length, "rid:", ridB64);
    const staticFile = join(ROOT, "target/tmp-phone-static.hex");
    const sim1 = spawn(PHONE_BIN, [
      "--qr-hex",
      qrBytes.toString("hex"),
      "--url",
      relayUrlFor(relays[0], ridB64),
      "--static-out",
      staticFile,
    ]);
    sim1.stdout.on("data", (d) => process.stdout.write(`[phone] ${d}`));
    sim1.stderr.on("data", (d) => process.stderr.write(`[phone] ${d}`));

    const { pins, relay } = await completion;

    // Phase B: an in-ceremony session frame round trip over the
    // still-open socket (proves seal/open against the phone's
    // responder before the room dies).
    const seal = await call("tether_session_seal", {
      plaintext_b64: b64(new TextEncoder().encode(JSON.stringify({ t: "ping", ts: Date.now() }))),
    });
    const pongFrame = await new Promise((res, rej) => {
      const t = setTimeout(() => rej(new Error("no in-ceremony pong")), 15_000);
      const prev = relay.onframe;
      relay.onframe = (bytes) => {
        relay.onframe = prev;
        clearTimeout(t);
        res(bytes);
      };
      relay.send(Buffer.from(seal.frame_b64, "base64"));
    });
    const opened = await call("tether_session_open", {
      frame_b64: b64(pongFrame),
    });
    const pongText = new TextDecoder().decode(Buffer.from(opened.plaintext_b64, "base64"));
    if (!pongText.includes('"t":"pong"')) {
      throw new Error(`unexpected in-ceremony frame: ${pongText}`);
    }
    console.log("[smoke] in-ceremony pong:", pongText);

    // Phase C: the popup path — a fresh session from the persisted
    // pins alone, against a resumed phone (the paired-device shape).
    // The phone's PRIVATE per-pairing static comes from its own
    // record, never from the extension's pins.
    const staticHex = readFileSync(staticFile, "utf8").trim();
    const pairingHex = readFileSync(`${staticFile}.pairing`, "utf8").trim();
    const ridHex = readFileSync(`${staticFile}.rid`, "utf8").trim();
    const sim2 = spawn(PHONE_BIN, [
      "--resume",
      pairingHex,
      ridHex,
      staticHex,
      "--url",
      relayUrlFor(relays[0], ridToB64url(ridHex)),
    ]);
    sim2.stdout.on("data", (d) => process.stdout.write(`[phone2] ${d}`));
    sim2.stderr.on("data", (d) => process.stderr.write(`[phone2] ${d}`));
    await new Promise((r) => setTimeout(r, 200));

    const pong = await runTetherPing({
      call,
      now: () => Date.now(),
      pins: pins.pins,
      relays,
      openRelay: (url) => new TetherRelay(url),
      frameTimeoutMs: 15_000,
    });
    console.log("[smoke] popup ping rtt:", pong.rttMs, "ms");

    relay._realClose?.();
    for (const [name, child] of [["sim1", sim1], ["sim2", sim2]]) {
      const code = await waitExit(child, 15_000);
      if (name === "sim2" && code !== 0) {
        throw new Error(`${name} exited ${code}`);
      }
      if (code === -1) child.kill("SIGKILL");
    }
    console.log("[smoke] PASS");
  } finally {
    relayProc.kill("SIGTERM");
  }
}

main().then(
  () => process.exit(0),
  (e) => {
    console.error("[smoke] FAIL:", e.message);
    process.exit(1);
  },
);
