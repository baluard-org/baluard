// Guard against calling unimplemented daemon routes from the desktop UI.
// Every literal passed to daemon("...") in desktop/src/ must resolve to a
// handler arm in baluard-runtime/src/wire.rs or baluard-daemon/src/.

import { describe, it, expect } from "vitest";
import fs from "node:fs";
import path from "node:path";

const DESKTOP_SRC = path.resolve(import.meta.dirname, "..");
const REPO_ROOT = path.resolve(DESKTOP_SRC, "..", "..");

const HANDLER_FILES = [
  path.join(REPO_ROOT, "crates/baluard-runtime/src/wire.rs"),
  path.join(REPO_ROOT, "crates/baluard-daemon/src/handler.rs"),
  path.join(REPO_ROOT, "crates/baluard-daemon/src/mcp.rs"),
  path.join(REPO_ROOT, "crates/baluard-daemon/src/agents.rs"),
];

// Best-effort focus-pull hook in AutoSyncContext.jsx; not yet wired in runtime.
const KNOWN_UNWIRED = new Set(["sync.autosync_nudge_pull"]);

function collectUiRoutes(dir, out = new Set()) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    if (ent.name === "__tests__") continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) {
      collectUiRoutes(full, out);
    } else if (/\.(js|jsx)$/.test(ent.name)) {
      const text = fs.readFileSync(full, "utf8");
      for (const m of text.matchAll(/\bdaemon\(\s*"([^"]+)"/g)) {
        out.add(m[1]);
      }
    }
  }
  return out;
}

function collectHandlerArms(files) {
  const arms = new Set();
  for (const file of files) {
    const text = fs.readFileSync(file, "utf8");
    // Match single arms `"foo.bar" =>`, multi-arms `"a" | "b" =>`, and `== "foo.bar"`.
    for (const m of text.matchAll(/((?:"[a-z0-9_.]+"\s*\|\s*)*"[a-z0-9_.]+"\s*)=>|==\s*"([a-z0-9_.]+)"/g)) {
      if (m[2]) {
        arms.add(m[2]);
      } else if (m[1]) {
        for (const lit of m[1].matchAll(/"([a-z0-9_.]+)"/g)) {
          arms.add(lit[1]);
        }
      }
    }
  }
  return arms;
}

describe("desktop daemon() route coverage", () => {
  it("every daemon(\"...\") literal in desktop/src/ has a Rust handler arm", () => {
    const uiRoutes = collectUiRoutes(DESKTOP_SRC);
    const handlerArms = collectHandlerArms(HANDLER_FILES);

    expect(uiRoutes.size).toBeGreaterThan(50);

    const missing = [...uiRoutes].filter(
      (route) => !handlerArms.has(route) && !KNOWN_UNWIRED.has(route),
    );
    expect(missing).toEqual([]);
  });
});
