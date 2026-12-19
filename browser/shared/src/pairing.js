// Dedicated pairing tab (ADR 0114: the ceremony cannot run in a popup —
// popups die on focus loss). Plain DOM, one-shot page: it walks the QR →
// SAS → session confirmation flow, persists the committed pins for the
// background service worker's session phase, and is done.

import QRCode from "qrcode";
import { loadWasmCore } from "./wasm-core.js";
import { t } from "./i18n.js";
import { createPairingController } from "./tether-client.js";
import { TetherRelay, relayUrlFor, parseRelayList } from "./tether-relay.js";

const SEED_KEY = "tetherIdentitySeed";
const PAIRING_KEY = "tetherPairing";

const CSS = `
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body {
  margin: 0; min-height: 100vh; display: flex; align-items: center;
  justify-content: center; padding: 24px;
  font: 14px/1.5 system-ui, -apple-system, sans-serif;
  background: #0d1414; color: #e7efee;
}
@media (prefers-color-scheme: light) {
  body { background: #f4f6f4; color: #172523; }
}
.pair-card {
  width: 100%; max-width: 420px; text-align: center;
  background: rgba(255,255,255,0.03); border: 1px solid rgba(128,160,150,0.18);
  border-radius: 16px; padding: 28px 24px;
}
.pair-title { font-size: 18px; font-weight: 650; margin: 0 0 6px; }
.pair-desc { margin: 0 0 18px; opacity: 0.75; }
.pair-qr { display: inline-block; background: #fff; border-radius: 12px; padding: 14px; }
.pair-qr canvas { display: block; image-rendering: pixelated; }
.pair-status { margin-top: 16px; opacity: 0.7; }
.pair-ttl { margin-top: 4px; font-variant-numeric: tabular-nums; opacity: 0.55; }
.sas-digits {
  font-size: 30px; font-weight: 700; letter-spacing: 0.06em;
  font-variant-numeric: tabular-nums; margin: 14px 0 2px;
}
.sas-fp { font-size: 11px; opacity: 0.55; margin-bottom: 18px; }
.pair-actions { display: flex; gap: 10px; justify-content: center; margin-top: 12px; }
button {
  font: inherit; border-radius: 10px; padding: 9px 18px; cursor: pointer;
  border: 1px solid rgba(128,160,150,0.35); background: transparent; color: inherit;
}
button.primary { background: #9dce47; border-color: #9dce47; color: #10230c; font-weight: 650; }
button.primary:disabled { opacity: 0.5; cursor: default; }
.pair-error { color: #e5484d; }
.pair-ok { color: #67c23a; font-weight: 600; }
.hidden { display: none; }
`;

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function drawQr(canvas, qrB64) {
  const raw = atob(qrB64);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  const qr = QRCode.create([{ data: bytes, mode: "byte" }], {
    errorCorrectionLevel: "M",
  });
  const scale = 6;
  const quiet = 4;
  const dim = qr.modules.size + quiet * 2;
  canvas.width = dim * scale;
  canvas.height = dim * scale;
  const g = canvas.getContext("2d");
  g.fillStyle = "#ffffff";
  g.fillRect(0, 0, canvas.width, canvas.height);
  g.fillStyle = "#0d1414";
  for (let r = 0; r < qr.modules.size; r++) {
    for (let c = 0; c < qr.modules.size; c++) {
      if (qr.modules.get(r, c)) {
        g.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
      }
    }
  }
}

export async function getIdentitySeed() {
  const stored = await chrome.storage.local.get([SEED_KEY]);
  if (stored[SEED_KEY]) return stored[SEED_KEY];
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  const b64 = btoa(s);
  await chrome.storage.local.set({ [SEED_KEY]: b64 });
  // A concurrent pairing tab may have won the write; its seed is the
  // identity now - re-read and adopt the stored value.
  const again = await chrome.storage.local.get([SEED_KEY]);
  return again[SEED_KEY] || b64;
}

async function getRelays() {
  const stored = await chrome.storage.local.get(["settings"]);
  const relays = parseRelayList(stored.settings?.tetherRelays);
  return relays;
}

function render() {
  document.body.innerHTML = "";
  const style = document.createElement("style");
  style.textContent = CSS;
  document.head.appendChild(style);

  const card = el("div", "pair-card");
  card.appendChild(el("h1", "pair-title", t("pairingTitle")));
  const desc = el("p", "pair-desc", t("pairingScanDesc"));
  card.appendChild(desc);

  const qrWrap = el("div", "pair-qr hidden");
  const canvas = document.createElement("canvas");
  qrWrap.appendChild(canvas);
  card.appendChild(qrWrap);

  const status = el("div", "pair-status", t("pairingStarting"));
  card.appendChild(status);
  const ttl = el("div", "pair-ttl hidden");
  card.appendChild(ttl);

  const sasBlock = el("div", "hidden");
  sasBlock.appendChild(el("div", "sas-digits"));
  sasBlock.appendChild(el("div", "sas-fp"));
  card.appendChild(sasBlock);

  const actions = el("div", "pair-actions hidden");
  const confirmBtn = el("button", "primary", t("pairingConfirm"));
  const denyBtn = el("button", "", t("pairingDeny"));
  actions.appendChild(confirmBtn);
  actions.appendChild(denyBtn);
  card.appendChild(actions);

  document.body.appendChild(card);
  return { desc, qrWrap, canvas, status, ttl, sasBlock, actions, confirmBtn, denyBtn };
}

export function showStates(ui, phase, data) {
  ui.qrWrap.classList.toggle("hidden", phase !== "qr");
  const sasVisible = phase === "sas" || phase === "sas_holding";
  const awaitingPhone = Boolean(data && data.awaitingPhone);
  ui.actions.classList.toggle("hidden", !sasVisible || awaitingPhone);
  ui.sasBlock.classList.toggle("hidden", !sasVisible);
  switch (phase) {
    case "qr":
      drawQr(ui.canvas, data.qrB64);
      ui.status.textContent = t("pairingWaiting");
      ui.status.classList.remove("pair-error", "pair-ok");
      ui.ttl.classList.remove("hidden");
      break;
    case "sas":
      ui.sasBlock.firstChild.textContent = data.digits;
      ui.sasBlock.children[1].textContent = data.fingerprint;
      ui.status.textContent = t("pairingSasPrompt");
      ui.status.classList.remove("pair-error", "pair-ok");
      ui.ttl.classList.add("hidden");
      break;
    case "sas_holding":
      // The digits stay on screen from the sas render; this branch
      // must never touch data (N1: holding fires with no payload).
      ui.status.textContent = t(
        awaitingPhone ? "pairingWaitingPhone" : "pairingSasPrompt",
      );
      ui.status.classList.remove("pair-error", "pair-ok");
      ui.ttl.classList.add("hidden");
      break;
    case "completing":
      ui.status.textContent = t("pairingCompleting");
      ui.ttl.classList.add("hidden");
      break;
    case "paired":
      ui.status.textContent = t("pairingSuccess");
      ui.status.classList.add("pair-ok");
      if (data && data.persistFailed) ui.status.textContent = t("pairingPersistFailed");
      ui.ttl.classList.add("hidden");
      break;
    case "expired":
      ui.status.textContent = t("pairingExpired");
      ui.status.classList.add("pair-error");
      ui.ttl.classList.add("hidden");
      break;
    default:
      ui.status.textContent = t("pairingFailed");
      ui.status.classList.add("pair-error");
      ui.ttl.classList.add("hidden");
      break;
  }
}

async function main() {
  const ui = render();

  const relays = await getRelays();
  if (relays.length === 0) {
    ui.status.textContent = t("pairingNoRelay");
    ui.status.classList.add("pair-error");
    return;
  }

  const wasm = await loadWasmCore({});
  const seedB64 = await getIdentitySeed();

  let ttlTimer = null;
  let deadlineMs = 0;
  const controller = createPairingController({
    call: (op, payload) => wasm.call(op, payload),
    now: () => Date.now(),
    openRelay: (base, ridB64) => new TetherRelay(relayUrlFor(base, ridB64)),
    persist: async (record) => {
      await chrome.storage.local.set({ [PAIRING_KEY]: record });
      await chrome.storage.local.remove(["tetherUnreachableStamps"]);
    },
    onState: (phase, data) => {
      if (phase === "qr") {
        deadlineMs = data.deadlineMs;
        if (!ttlTimer) {
          ttlTimer = setInterval(() => {
            const left = Math.max(0, Math.ceil((deadlineMs - Date.now()) / 1000));
            ui.ttl.textContent = t("pairingTtl", { seconds: left });
          }, 500);
        }
      }
      if (phase === "paired" || phase === "failed" || phase === "expired") {
        clearInterval(ttlTimer);
        ttlTimer = null;
      }
      showStates(ui, phase, data);
    },
  });

  ui.confirmBtn.addEventListener("click", () => void controller.confirmSas());
  ui.denyBtn.addEventListener("click", () => controller.deny());
  window.addEventListener("pagehide", () => controller.dispose());

  await controller.start({ relays, identSeedB64: seedB64 });
}

// Auto-boot only on the real pairing page; importing this module from
// tests must not start the flow (it would need the chrome mock).
if (document.getElementById("pair-root")) void main();
