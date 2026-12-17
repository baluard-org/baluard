import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, cleanup } from "@solidjs/testing-library";

// Controlled daemon status body so tests can walk the poller through
// offline/idle episodes exactly as the 10s poll would.
const statusBody = vi.fn(() => ({ active: true, state: "idle", last_sync: null, pull_seq: 0, pending: 0, conflicts_resolved: 0 }));
vi.mock("../lib/daemon.js", () => ({
  daemon: vi.fn((cmd) =>
    cmd === "sync.autosync_status"
      ? Promise.resolve(JSON.stringify(statusBody()))
      : Promise.resolve("{}"),
  ),
}));
const toastError = vi.fn();
vi.mock("../context/toastSignal.js", () => ({
  toastError: (...a) => toastError(...a),
}));
vi.mock("../context/VaultSwitcherContext.jsx", () => ({
  useVaultSwitcher: () => ({ activeSlug: () => "test-vault" }),
}));
vi.mock("../context/ConflictResolutionContext.jsx", () => ({
  useConflictResolution: () => ({ enqueue: vi.fn(), clear: vi.fn() }),
}));
vi.mock("../lib/conflictFlow.js", () => ({
  fetchPendingConflict: vi.fn().mockResolvedValue("{}"),
  toPendingConflict: vi.fn(() => null),
}));
vi.mock("../i18n/index.jsx", () => ({ useI18n: () => ({ t: (k) => k }) }));

import { AutoSyncProvider, useAutoSync } from "../context/AutoSyncContext.jsx";

// Probe reaching into the context's exposed refresh().
function Probe(props) {
  const autosync = useAutoSync();
  props.onReady(autosync);
  return null;
}

const tick = () => new Promise((r) => setTimeout(r, 0));

describe("AutoSyncContext offline toasts", () => {
  beforeEach(() => {
    statusBody.mockReturnValue({ active: true, state: "idle", last_sync: null, pull_seq: 0, pending: 0, conflicts_resolved: 0 });
    toastError.mockClear();
    cleanup();
  });

  const mount = async () => {
    let captured;
    render(() => (
      <AutoSyncProvider>
        <Probe onReady={(fn) => (captured = fn)} />
      </AutoSyncProvider>
    ));
    await tick();
    return captured;
  };

  it("announces the transition into offline exactly once", async () => {
    const autosync = await mount();
    statusBody.mockReturnValue({ active: true, state: "offline", last_sync: null, pull_seq: 0, pending: 0, conflicts_resolved: 0 });
    await autosync.refresh();
    await tick();
    expect(toastError).toHaveBeenCalledTimes(1);
    expect(toastError).toHaveBeenCalledWith("autosync.offline");
    // Staying offline across later polls must not repeat the toast.
    await autosync.refresh();
    await tick();
    expect(toastError).toHaveBeenCalledTimes(1);
  });

  it("stays silent on recovery and re-announces a new episode", async () => {
    const autosync = await mount();
    statusBody.mockReturnValue({ active: true, state: "offline", last_sync: null, pull_seq: 0, pending: 0, conflicts_resolved: 0 });
    await autosync.refresh();
    await tick();
    expect(toastError).toHaveBeenCalledTimes(1);
    statusBody.mockReturnValue({ active: true, state: "idle", last_sync: 1, pull_seq: 0, pending: 0, conflicts_resolved: 0 });
    await autosync.refresh();
    await tick();
    expect(toastError).toHaveBeenCalledTimes(1);
    statusBody.mockReturnValue({ active: true, state: "offline", last_sync: null, pull_seq: 0, pending: 0, conflicts_resolved: 0 });
    await autosync.refresh();
    await tick();
    expect(toastError).toHaveBeenCalledTimes(2);
  });
});
