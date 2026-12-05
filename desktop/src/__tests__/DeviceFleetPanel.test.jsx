import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";
import { createSignal } from "solid-js";

const daemonMock = vi.fn();
const refreshMock = vi.fn().mockResolvedValue(undefined);
const [fleetSig, setFleetSig] = createSignal([]);
const [selfSig, setSelfSig] = createSignal("dev-1");
const [pqSig, setPqSig] = createSignal(null);
const [adminSig, setAdminSig] = createSignal(true);
const [revokeWarnSig, setRevokeWarnSig] = createSignal(null);

vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => ({
    deviceFleet: () => fleetSig(),
    selfDeviceId: () => selfSig(),
    pqFleet: () => pqSig(),
    canCompletePqUpgrade: () => adminSig(),
    revokeWarning: () => revokeWarnSig(),
    setRevokeWarning: setRevokeWarnSig,
    refreshDeviceFleet: refreshMock,
  }),
}));

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k) => k }),
}));

vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
}));

vi.mock("../context/toastSignal.js", () => ({
  toastError: vi.fn(),
}));

import DeviceFleetPanel from "../components/DeviceFleetPanel.jsx";

describe("DeviceFleetPanel chip-guard badge", () => {
  beforeEach(() => {
    cleanup();
    daemonMock.mockReset();
    setSelfSig("dev-1");
    setFleetSig([
      { id: "dev-1", name: "Primary Desktop", last_push: null, needs_pq_update: false },
      { id: "dev-2", name: "Old Phone", last_push: null, needs_pq_update: false },
    ]);
  });

  it("shows the chip-guard badge on this device only when the seal is v2-hw", async () => {
    daemonMock.mockImplementation((action) => {
      if (action === "vault.hw_status") {
        return Promise.resolve(JSON.stringify({ seal: "v2-hw", enabled: true, backend: "secure_enclave" }));
      }
      return Promise.resolve("");
    });
    const rendered = render(() => <DeviceFleetPanel />);
    await waitFor(() => expect(rendered.getByTestId("chip-guard-badge")).toBeTruthy());
    // The badge must name only the self row: other devices' seal state is
    // local to them (device-privkey.json never syncs).
    expect(rendered.getAllByTestId("chip-guard-badge").length).toBe(1);
    expect(rendered.getByText("devices.chipGuarded")).toBeTruthy();
  });

  it("shows no badge for v1 seals, unsealed vaults, or a failing hw_status", async () => {
    daemonMock.mockImplementation((action) => {
      if (action === "vault.hw_status") return Promise.resolve(JSON.stringify({ seal: "v1" }));
      return Promise.resolve("");
    });
    const rendered = render(() => <DeviceFleetPanel />);
    await waitFor(() => expect(refreshMock).toHaveBeenCalled());
    expect(rendered.queryByTestId("chip-guard-badge")).toBeNull();

    cleanup();
    daemonMock.mockImplementation(() => Promise.reject(new Error("daemon gone")));
    const second = render(() => <DeviceFleetPanel />);
    await waitFor(() => expect(refreshMock).toHaveBeenCalledTimes(2));
    expect(second.queryByTestId("chip-guard-badge")).toBeNull();
  });
});

describe("DeviceFleetPanel PQ rollout UI", () => {
  beforeEach(() => {
    cleanup();
    daemonMock.mockReset();
    refreshMock.mockClear();
    setSelfSig("dev-1");
    setAdminSig(true);
    setRevokeWarnSig(null);
    setFleetSig([
      {
        id: "dev-1",
        name: "Primary Desktop",
        last_push: new Date().toISOString(),
        needs_pq_update: false,
      },
      {
        id: "dev-2",
        name: "Old Phone",
        last_push: null,
        needs_pq_update: true,
      },
    ]);
    setPqSig({
      all_hybrid: false,
      classic_device_ids: ["dev-2"],
      hybrid_device_ids: ["dev-1"],
      grace_expired: true,
    });
  });

  it("renders Update needed badge for outdated devices and completes upgrade after confirm", async () => {
    daemonMock.mockResolvedValueOnce(JSON.stringify({ excluded_device_ids: ["dev-2"] }));
    const { getByText, queryByText } = render(() => <DeviceFleetPanel />);

    expect(getByText("devices.needsUpdate")).toBeTruthy();
    expect(getByText("devices.pqGraceExpiredTitle")).toBeTruthy();

    fireEvent.click(getByText("devices.pqFinishUpgrade"));
    const modal = await waitFor(() => {
      const el = document.querySelector('[role="dialog"]');
      expect(el).toBeTruthy();
      return el;
    });

    const confirmBtns = Array.from(modal.querySelectorAll("button"));
    const confirmBtn = confirmBtns.find((b) => b.textContent.includes("devices.pqFinishUpgrade"));
    fireEvent.click(confirmBtn);

    await waitFor(() => {
      expect(daemonMock).toHaveBeenCalledWith(
        "vault.pq_rotate_epoch",
        JSON.stringify({ exclude_classic_devices: true })
      );
    });
    await waitFor(() => {
      expect(queryByText("devices.pqUpgradeDoneTitle")).toBeTruthy();
    });
    expect(refreshMock).toHaveBeenCalled();
  });
});
