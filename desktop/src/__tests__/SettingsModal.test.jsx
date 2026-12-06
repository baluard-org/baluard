// Tests for desktop/src/components/SettingsModal.jsx — the big settings
// modal (765 lines). We test the user-facing behavior of the General +
// Data tabs without trying to cover every child panel.
//
// Heavy child components (DeviceFleetPanel, SyncTab, BridgeTab,
// FocusTrap) are stubbed to a div so the modal mounts without dragging
// in their entire context trees.

import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";

// ── Mocks (hoisted) ───────────────────────────────────────────

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k, vars) => (vars ? `${k}(${JSON.stringify(vars)})` : k), locale: () => "en", setLocale: vi.fn() }),
  I18nProvider: (props) => props.children,
}));

const daemonMock = vi.fn();
const desktopBridgeMocks = vi.hoisted(() => ({
  showWindow: vi.fn(() => Promise.resolve()),
  getDesktopPrefs: vi.fn(() => Promise.resolve({ run_in_background: true, close_to_tray: false, start_hidden: false, allow_screenshots: false })),
  setAllowScreenshots: vi.fn(() => Promise.resolve()),
  setRunInBackground: vi.fn(() => Promise.resolve()),
  setCloseToTray: vi.fn(() => Promise.resolve()),
  setStartHidden: vi.fn(() => Promise.resolve()),
  getRenderState: vi.fn(() => Promise.resolve({ linux: false })),
  setCompatibleRendering: vi.fn(() => Promise.resolve()),
}));
vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
  showWindow: desktopBridgeMocks.showWindow,
  getDesktopPrefs: desktopBridgeMocks.getDesktopPrefs,
  setRunInBackground: desktopBridgeMocks.setRunInBackground,
  setCloseToTray: desktopBridgeMocks.setCloseToTray,
  setStartHidden: desktopBridgeMocks.setStartHidden,
  getRenderState: desktopBridgeMocks.getRenderState,
  setCompatibleRendering: desktopBridgeMocks.setCompatibleRendering,
  setAllowScreenshots: desktopBridgeMocks.setAllowScreenshots,
}));

const autostartMocks = vi.hoisted(() => ({
  isEnabled: vi.fn(() => Promise.resolve(false)),
  enable: vi.fn(() => Promise.resolve()),
  disable: vi.fn(() => Promise.resolve()),
}));
vi.mock("@tauri-apps/plugin-autostart", () => ({
  isEnabled: autostartMocks.isEnabled,
  enable: autostartMocks.enable,
  disable: autostartMocks.disable,
}));

vi.mock("../lib/biometry.js", () => ({ biometryAvailable: vi.fn().mockResolvedValue(false) }));

const themeMock = { value: "system", set: vi.fn() };
vi.mock("../context/themeSignal.js", () => ({
  theme: () => "system",
  setTheme: (t) => themeMock.set(t),
}));

const vaultMock = {
  showSettingsModal: vi.fn(() => true),
  setShowSettingsModal: vi.fn(),
  refreshProfile: vi.fn().mockResolvedValue(undefined),
  refreshCiphers: vi.fn().mockResolvedValue(undefined),
};
const authMock = { signOut: vi.fn() };

import { useVault as realUseVault } from "../context/VaultContext.jsx";
import { useAuth as realUseAuth } from "../context/AuthContext.jsx";
import { createSignal as realCreateSignal, flush } from "solid-js";

vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => vaultMock,
  VaultContext: { Provider: (p) => p.children },
}));
vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => authMock,
  AuthContext: { Provider: (p) => p.children },
}));

vi.mock("../context/toastSignal.js", () => ({
  toast: vi.fn(),
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  toastWarning: vi.fn(),
  toasts: { length: 0 },
}));

// Heavy child panels: stub them.
vi.mock("../components/DeviceFleetPanel.jsx", () => ({ default: () => <div data-testid="device-fleet" /> }));
vi.mock("../components/SyncTab.jsx", () => ({ default: () => <div data-testid="sync-tab" /> }));
vi.mock("../components/BridgeTab.jsx", () => ({ default: () => <div data-testid="bridge-tab" /> }));
vi.mock("../components/PeopleTab.jsx", () => ({ default: () => <div data-testid="people-tab" /> }));
vi.mock("../components/SpaceTab.jsx", () => ({ default: () => <div data-testid="space-tab" /> }));
vi.mock("../components/CollectionsTab.jsx", () => ({ default: () => <div data-testid="collections-tab" /> }));
vi.mock("../components/GroupsTab.jsx", () => ({ default: () => <div data-testid="groups-tab" /> }));
vi.mock("../components/ContactsTab.jsx", () => ({ default: () => <div data-testid="contacts-tab" /> }));
vi.mock("../components/OutboxesTab.jsx", () => ({ default: () => <div data-testid="outboxes-tab" /> }));
vi.mock("../components/FocusTrap.jsx", () => ({ default: () => null }));

import { toastSuccess as toastSuccessMock, toastError as toastErrorMock, toastWarning as toastWarningMock } from "../context/toastSignal.js";

import SettingsModal from "../components/SettingsModal.jsx";

// The shared reprompt modal is what asks for the master password when
// the agent is turned on.
const repromptMock = { show: vi.fn(), hide: vi.fn() };

describe("SettingsModal", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    repromptMock.show.mockClear();
    repromptMock.hide.mockClear();
    globalThis.window.__baluardReprompt = repromptMock;
    vaultMock.showSettingsModal.mockReturnValue(true);
    themeMock.set.mockClear();
    authMock.signOut.mockClear();
    vaultMock.refreshProfile.mockClear();
    // Default settings payload
    daemonMock.mockImplementation((action) => {
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: false, auto_approve: false }));
      }
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({
          vault_timeout: "15m",
          fetch_favicons: false,
          display_name: "Alice",
          avatar_ext: "png",
        }));
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      return Promise.resolve("");
    });
  });

  it("does not render when showSettingsModal=false", () => {
    vaultMock.showSettingsModal.mockReturnValue(false);
    const { queryByRole } = render(() => <SettingsModal />);
    expect(queryByRole("dialog")).toBeNull();
  });

  it("renders the dialog when open", async () => {
    const { getByRole } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByRole("dialog")).toBeTruthy());
  });

  it("renders General + Data tabs", async () => {
    const { getByText } = render(() => <SettingsModal />);
    await waitFor(() => {
      expect(getByText("settings.tabGeneral", { exact: false })).toBeTruthy();
    });
    expect(getByText("settings.tabData", { exact: false })).toBeTruthy();
  });

  it("renders Devices tab", async () => {
    const { getByText } = render(() => <SettingsModal />);
    await waitFor(() => {
      expect(getByText("settings.tabDevices", { exact: false })).toBeTruthy();
    });
  });

  it("renders Agents tab", async () => {
    const { getByText } = render(() => <SettingsModal />);
    await waitFor(() => {
      expect(getByText("settings.tabAgents", { exact: false })).toBeTruthy();
    });
  });

  it("groups General settings into sections and collapses advanced options", async () => {
    const { getByText, getByTestId } = render(() => <SettingsModal />);
    await waitFor(() => {
      expect(getByText("settings.sectionProfileAppearance")).toBeTruthy();
    });
    expect(getByText("settings.sectionSecurityPrivacy")).toBeTruthy();
    expect(getByText("settings.sectionAppBehavior")).toBeTruthy();
    const details = getByTestId("settings-advanced-details");
    expect(details.open).toBe(false);
    expect(details.contains(getByTestId("ssh-agent-toggle"))).toBe(true);
  });

  it("loads settings on open and pre-fills the auto-lock select", async () => {
    daemonMock.mockImplementationOnce((action) => {
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "1h", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }));
      }
      return daemonMock.getMockImplementation()(action);
    });
    const { container } = render(() => <SettingsModal />);
    // The select element for the auto-lock preset reflects the loaded value.
    await waitFor(() => {
      const sel = container.querySelector("select");
      expect(sel).toBeTruthy();
      expect(sel.value).toBe("1h");
    });
  });

  it("changing the auto-lock select calls daemon settings.set with the new token", async () => {
    const { container } = render(() => <SettingsModal />);
    await waitFor(() => expect(container.querySelector("select")).toBeTruthy());
    const sel = container.querySelector("select");
    // Set the value to "30m" and dispatch a change event.
    sel.value = "30m";
    fireEvent.change(sel);
    flush();
    await waitFor(() =>
      expect(daemonMock).toHaveBeenCalledWith(
        "settings.set",
        JSON.stringify({ vault_timeout: "30m" }),
      )
    );
  });

  it("clicking the Light theme button calls setTheme + daemon settings.set", async () => {
    const { getByText } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByText("settings.lightMode", { exact: false })).toBeTruthy());
    fireEvent.click(getByText("settings.lightMode", { exact: false }));
    flush();
    expect(themeMock.set).toHaveBeenCalledWith("light");
    await waitFor(() =>
      expect(daemonMock).toHaveBeenCalledWith(
        "settings.set",
        JSON.stringify({ theme: "light" }),
      )
    );
  });

  it("clicking the Data tab shows the import/export panel", async () => {
    const { getByText } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByText("settings.tabData", { exact: false })).toBeTruthy());
    fireEvent.click(getByText("settings.tabData", { exact: false }));
    flush();
    // The data tab reveals the import/export headings.
    expect(getByText("settings.importTitle", { exact: false })).toBeTruthy();
  });

  describe("launch at login + start hidden", () => {
    beforeEach(() => {
      autostartMocks.isEnabled.mockResolvedValue(false);
      autostartMocks.enable.mockClear();
      autostartMocks.disable.mockClear();
      desktopBridgeMocks.setStartHidden.mockClear();
    });

    it("renders both toggles off by default", async () => {
      const { getByTestId } = render(() => <SettingsModal />);
      await waitFor(() => expect(getByTestId("launch-at-login-toggle")).toBeTruthy());
      expect(getByTestId("launch-at-login-toggle").textContent).toBe("settings.disabled");
      expect(getByTestId("start-hidden-toggle").textContent).toBe("settings.disabled");
    });

    it("launch-at-login toggle calls the OS autostart enable and flips on", async () => {
      const { getByTestId } = render(() => <SettingsModal />);
      await waitFor(() => expect(getByTestId("launch-at-login-toggle")).toBeTruthy());
      fireEvent.click(getByTestId("launch-at-login-toggle"));
      await waitFor(() => expect(autostartMocks.enable).toHaveBeenCalledTimes(1));
      flush();
      expect(getByTestId("launch-at-login-toggle").textContent).toBe("settings.enabled");
    });

    it("launch-at-login toggle calls disable when currently enabled", async () => {
      autostartMocks.isEnabled.mockResolvedValue(true);
      const { getByTestId } = render(() => <SettingsModal />);
      await waitFor(() =>
        expect(getByTestId("launch-at-login-toggle").textContent).toBe("settings.enabled"),
      );
      fireEvent.click(getByTestId("launch-at-login-toggle"));
      await waitFor(() => expect(autostartMocks.disable).toHaveBeenCalledTimes(1));
    });

    it("start-hidden toggle persists the pref and flips on", async () => {
      const { getByTestId } = render(() => <SettingsModal />);
      await waitFor(() => expect(getByTestId("start-hidden-toggle")).toBeTruthy());
      fireEvent.click(getByTestId("start-hidden-toggle"));
      await waitFor(() => expect(desktopBridgeMocks.setStartHidden).toHaveBeenCalledWith(true));
      flush();
      expect(getByTestId("start-hidden-toggle").textContent).toBe("settings.enabled");
    });

    it("launch-at-login failure rolls the toggle back", async () => {
      autostartMocks.enable.mockRejectedValueOnce(new Error("denied"));
      const { getByTestId } = render(() => <SettingsModal />);
      await waitFor(() => expect(getByTestId("launch-at-login-toggle")).toBeTruthy());
      fireEvent.click(getByTestId("launch-at-login-toggle"));
      await waitFor(() => expect(autostartMocks.enable).toHaveBeenCalledTimes(1));
      flush();
      expect(getByTestId("launch-at-login-toggle").textContent).toBe("settings.disabled");
    });
  });
});

describe("SettingsModal security-key guard flow", () => {
  beforeEach(() => {
    repromptMock.show.mockClear();
    repromptMock.hide.mockClear();
    globalThis.window.__baluardReprompt = repromptMock;
    daemonMock.mockReset();
    toastSuccessMock.mockClear();
    toastErrorMock.mockClear();
    toastWarningMock.mockClear();
  });

  // The runtime hw_status shape for a machine whose only usable backend
  // is a FIDO security key (tap on every use, no consent support).
  const fidoStatus = (over = {}) =>
    JSON.stringify({
      capable: true,
      backend: "fido2",
      backends: [
        { backend: "fido2", capable: true, reason: null, interaction: "per-use" },
      ],
      seal: "v1",
      enabled: false,
      consent_supported: false,
      consent: false,
      attestation: null,
      ...over,
    });

  function mockBase(statusPayload, enableResponse) {
    daemonMock.mockImplementation((action) => {
      if (action === "settings.get") {
        return Promise.resolve(
          JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }),
        );
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.hw_status") return Promise.resolve(statusPayload);
      if (action === "vault.hw_enable") return enableResponse();
      return Promise.resolve("");
    });
  }

  async function openDataTab(rendered) {
    await waitFor(() => expect(rendered.getByText("settings.tabData", { exact: false })).toBeTruthy());
    fireEvent.click(rendered.getByText("settings.tabData", { exact: false }));
    await waitFor(() => expect(rendered.getByTestId("hw-guard-card")).toBeTruthy());
  }

  it("the enable dialog stays confirm-disabled until the phrase ack, and the disable dialog never shows it", async () => {
    const hwEnable = vi.fn(() => Promise.resolve(JSON.stringify({ enabled: true, backend: "fido2" })));
    mockBase(fidoStatus(), hwEnable);
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);

    fireEvent.click(rendered.getByTestId("hw-toggle"));
    await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
    // No ack yet: confirm is disabled and hw_enable is unreachable.
    expect(rendered.getByTestId("confirm-accept").disabled).toBe(true);
    fireEvent.click(rendered.getByTestId("confirm-accept"));
    expect(hwEnable).not.toHaveBeenCalled();
    // Ack arms the confirm.
    fireEvent.click(rendered.getByTestId("hw-guard-phrase-ack"));
    await Promise.resolve();
    await Promise.resolve();
    expect(rendered.getByTestId("confirm-accept").disabled).toBe(false);

    // Closing and reopening resets the ack.
    fireEvent.click(rendered.getByText("entry.cancel"));
    fireEvent.click(rendered.getByTestId("hw-toggle"));
    await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
    expect((rendered.getByTestId("hw-guard-phrase-ack")).checked).toBe(false);

  });

  it("the disable dialog has no phrase ack and its confirm is armed immediately", async () => {
    const hwEnable = vi.fn(() => Promise.resolve(JSON.stringify({ enabled: true, backend: "fido2" })));
    mockBase(fidoStatus({ enabled: true, seal: "v2-hw" }), hwEnable);
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);

    fireEvent.click(rendered.getByTestId("hw-toggle"));
    await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
    expect(rendered.queryByTestId("hw-guard-phrase-ack")).toBeNull();
    expect(rendered.getByTestId("confirm-accept").disabled).toBe(false);
  });

  it("enabling on a tap key shows the touch panel naming the vault, cancel hides it, and the finish still toasts", async () => {
    let resolveEnable;
    mockBase(fidoStatus(), () => new Promise((res) => { resolveEnable = res; }));
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);

    fireEvent.click(rendered.getByTestId("hw-toggle"));
    await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
    fireEvent.click(rendered.getByTestId("hw-guard-phrase-ack"));
    // Solid 2.0 defers DOM updates to microtasks; let the ack land before
    // the confirm click reads disabled state.
    await Promise.resolve();
    await Promise.resolve();
    fireEvent.click(rendered.getByTestId("confirm-accept"));

    // The request is pending on the physical touch: the panel names the
    // vault (the i18n mock inlines vars as JSON).
    await waitFor(() => expect(rendered.getByTestId("hw-touch-wait")).toBeTruthy());
    expect(rendered.getByText(/hwTouchBodyName/).textContent).toContain("Alice");

    expect(rendered.getByTestId("hw-touch-cancel").textContent).toBe("common.hide");
    fireEvent.click(rendered.getByTestId("hw-touch-cancel"));
    flush();
    expect(rendered.queryByTestId("hw-touch-wait")).toBeNull();

    resolveEnable(JSON.stringify({ enabled: true, backend: "fido2", attestation: "verified" }));
    await waitFor(() => expect(toastSuccessMock).toHaveBeenCalledWith("settings.hwKeyEnabledToast"));
  });

  it("keeps a sealed key card visible when the key is unplugged and uses key copy", async () => {
    mockBase(
      fidoStatus({
        capable: false,
        seal: "v2-hw",
        enabled: true,
        backends: [{ backend: "fido2", capable: false, reason: "no-token", interaction: "per-use" }],
      }),
      () => Promise.resolve(""),
    );
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);
    expect(rendered.getByText("settings.hwKeyTitle")).toBeTruthy();
    expect(rendered.getByText("settings.hwKeyOn")).toBeTruthy();
  });

  it("does not probe the key while a touch operation is pending", async () => {
    vi.useFakeTimers();
    try {
      let resolveEnable;
      let statusCalls = 0;
      daemonMock.mockImplementation((action) => {
        if (action === "settings.get") {
          return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }));
        }
        if (action === "vault.avatar.get") return Promise.resolve("");
        if (action === "vault.pin_status" || action === "vault.biometric_status") {
          return Promise.resolve(JSON.stringify({ enabled: false }));
        }
        if (action === "vault.hw_status") {
          statusCalls += 1;
          return Promise.resolve(fidoStatus());
        }
        if (action === "vault.hw_enable") {
          return new Promise((resolve) => { resolveEnable = resolve; });
        }
        return Promise.resolve("");
      });
      const rendered = render(() => <SettingsModal />);
      await vi.advanceTimersByTimeAsync(50);
      fireEvent.click(rendered.getByText("settings.tabData", { exact: false }));
      await vi.advanceTimersByTimeAsync(50);
      fireEvent.click(rendered.getByTestId("hw-toggle"));
      await vi.advanceTimersByTimeAsync(50);
      fireEvent.click(rendered.getByTestId("hw-guard-phrase-ack"));
      await vi.advanceTimersByTimeAsync(1);
      fireEvent.click(rendered.getByTestId("confirm-accept"));
      await vi.advanceTimersByTimeAsync(50);
      const before = statusCalls;
      await vi.advanceTimersByTimeAsync(4500);
      expect(statusCalls).toBe(before);
      resolveEnable(JSON.stringify({ enabled: true, backend: "fido2", attestation: "verified" }));
      await vi.advanceTimersByTimeAsync(50);
    } finally {
      vi.useRealTimers();
    }
  });

  it("an unknown-vendor key still enables but warns instead of celebrating", async () => {
    mockBase(
      fidoStatus(),
      () => Promise.resolve(JSON.stringify({ enabled: true, backend: "fido2", attestation: "unknown-vendor" })),
    );
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);
    fireEvent.click(rendered.getByTestId("hw-toggle"));
    await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
    fireEvent.click(rendered.getByTestId("hw-guard-phrase-ack"));
    // Solid 2.0 defers DOM updates to microtasks; let the ack land before
    // the confirm click reads disabled state.
    await Promise.resolve();
    await Promise.resolve();
    fireEvent.click(rendered.getByTestId("confirm-accept"));

    await waitFor(() => expect(toastWarningMock).toHaveBeenCalledWith("settings.hwAttestUnknownToast"));
    expect(toastSuccessMock).not.toHaveBeenCalled();
  });

  it("an enabled tap seal reports the recorded attestation verdict", async () => {
    mockBase(
      fidoStatus({ seal: "v2-hw", enabled: true, attestation: "unknown-vendor" }),
      () => Promise.resolve(""),
    );
    const rendered = render(() => <SettingsModal />);
    await openDataTab(rendered);
    expect(rendered.getByText("settings.hwAttestUnknownShort")).toBeTruthy();
  });

  it("disabling demands the master password and sends it with the request", async () => {
    const repromptShow = vi.fn((cb) => cb("retype-my-pass"));
    window.__baluardReprompt = { show: repromptShow };
    try {
      const calls = [];
      daemonMock.mockImplementation((action, payload) => {
        calls.push([action, payload]);
        if (action === "settings.get") {
          return Promise.resolve(
            JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }),
          );
        }
        if (action === "vault.avatar.get") return Promise.resolve("");
        if (action === "vault.pin_status" || action === "vault.biometric_status") {
          return Promise.resolve(JSON.stringify({ enabled: false }));
        }
        if (action === "vault.hw_status") {
          return Promise.resolve(fidoStatus({ seal: "v2-hw", enabled: true }));
        }
        if (action === "vault.hw_disable") return Promise.resolve(JSON.stringify({ enabled: false }));
        return Promise.resolve("");
      });
      const rendered = render(() => <SettingsModal />);
      await openDataTab(rendered);

      fireEvent.click(rendered.getByTestId("hw-toggle"));
      await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
      fireEvent.click(rendered.getByTestId("confirm-accept"));
      flush();

      // The password collector gates the downgrade and its verified
      // password rides the disable request.
      expect(repromptShow).toHaveBeenCalled();
      const disable = calls.find(([a]) => a === "vault.hw_disable");
      expect(disable).toBeTruthy();
      expect(disable[1]).toBe("retype-my-pass");
      await waitFor(() => expect(toastSuccessMock).toHaveBeenCalledWith("settings.hwKeyDisabledToast"));
    } finally {
      delete window.__baluardReprompt;
    }
  });

  it("enabling never consults the password collector", async () => {
    const repromptShow = vi.fn();
    window.__baluardReprompt = { show: repromptShow };
    try {
      mockBase(fidoStatus(), () => Promise.resolve(JSON.stringify({ enabled: true, backend: "fido2", attestation: "verified" })));
      const rendered = render(() => <SettingsModal />);
      await openDataTab(rendered);
      fireEvent.click(rendered.getByTestId("hw-toggle"));
      await waitFor(() => expect(rendered.getByTestId("confirm-accept")).toBeTruthy());
      fireEvent.click(rendered.getByTestId("hw-guard-phrase-ack"));
      await Promise.resolve();
      await Promise.resolve();
      fireEvent.click(rendered.getByTestId("confirm-accept"));
      flush();
      await waitFor(() => expect(toastSuccessMock).toHaveBeenCalledWith("settings.hwKeyEnabledToast"));
      expect(repromptShow).not.toHaveBeenCalled();
    } finally {
      delete window.__baluardReprompt;
    }
  });

  it("does not accumulate hw-status polls across open/close cycles", async () => {
    vi.useFakeTimers();
    try {
      const [settingsOpen, setSettingsOpen] = realCreateSignal(true);
      vaultMock.showSettingsModal.mockImplementation(() => settingsOpen());
      let hwStatusCalls = 0;
      daemonMock.mockImplementation((action) => {
        if (action === "settings.get") {
          return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }));
        }
        if (action === "vault.avatar.get") return Promise.resolve("");
        if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
        if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
        if (action === "vault.hw_status") {
          hwStatusCalls += 1;
          return Promise.resolve(fidoStatus());
        }
        return Promise.resolve("");
      });
      render(() => <SettingsModal />);
      // Two full open/close cycles: each open used to start another
      // 4-second poll, so a leaked interval probes the token on every
      // tick of every past session.
      await vi.advanceTimersByTimeAsync(50);
      setSettingsOpen(false);
      await vi.advanceTimersByTimeAsync(50);
      setSettingsOpen(true);
      await vi.advanceTimersByTimeAsync(50);
      setSettingsOpen(false);
      await vi.advanceTimersByTimeAsync(50);
      setSettingsOpen(true);
      await vi.advanceTimersByTimeAsync(50);

      const before = hwStatusCalls;
      await vi.advanceTimersByTimeAsync(8100);
      expect(hwStatusCalls - before).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("re-probes the security key on an interval so a plugged key appears without a reopen", async () => {
    vi.useFakeTimers();
    try {
      let plugged = false;
      daemonMock.mockImplementation((action) => {
        if (action === "settings.get") {
          return Promise.resolve(
            JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }),
          );
        }
        if (action === "vault.avatar.get") return Promise.resolve("");
        if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
        if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
        if (action === "vault.hw_status") {
          return Promise.resolve(
            plugged
              ? fidoStatus()
              : JSON.stringify({ capable: false, reason: "no-token", backends: [{ backend: "fido2", capable: false, reason: "no-token", interaction: "per-use" }], seal: "v1", enabled: false, consent_supported: false, consent: false, attestation: null }),
          );
        }
        return Promise.resolve("");
      });
      const rendered = render(() => <SettingsModal />);
      await waitFor(() => expect(rendered.getByText("settings.tabData", { exact: false })).toBeTruthy());
      fireEvent.click(rendered.getByText("settings.tabData", { exact: false }));
      await vi.advanceTimersByTimeAsync(100);
      expect(rendered.queryByTestId("hw-guard-card")).toBeNull();

      plugged = true;
      await vi.advanceTimersByTimeAsync(4500);
      expect(rendered.getByTestId("hw-guard-card")).toBeTruthy();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("SettingsModal import feedback and processing", () => {
  beforeEach(() => {
    repromptMock.show.mockClear();
    repromptMock.hide.mockClear();
    globalThis.window.__baluardReprompt = repromptMock;
    daemonMock.mockReset();
    toastSuccessMock.mockClear();
    toastErrorMock.mockClear();
    toastWarningMock.mockClear();
    vaultMock.refreshCiphers.mockClear();
  });

  function setupDataTabMocks(importHandler) {
    daemonMock.mockImplementation((action, payload) => {
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false, display_name: "Alice", avatar_ext: "png" }));
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.hw_status") {
        return Promise.resolve(JSON.stringify({ capable: false, reason: "no-token", backends: [], seal: "v1", enabled: false, consent_supported: false, consent: false, attestation: null }));
      }
      if (action === "vault.import") return importHandler(payload);
      return Promise.resolve("");
    });
  }

  function mockNextFileInput(contents = '{"items":[]}') {
    const origCreate = document.createElement.bind(document);
    let capturedInput = null;
    const spy = vi.spyOn(document, "createElement").mockImplementation((tag, opts) => {
      const el = origCreate(tag, opts);
      if (tag === "input") {
        capturedInput = el;
        el.click = () => {
          const buf = new TextEncoder().encode(contents).buffer;
          Object.defineProperty(el, "files", {
            value: [{
              arrayBuffer: () => Promise.resolve(buf),
              text: () => Promise.resolve(contents),
            }],
            configurable: true,
          });
          el.onchange?.();
        };
      }
      return el;
    });
    return { restore: () => spy.mockRestore(), getInput: () => capturedInput };
  }

  it("shows processing animation while importing and renders inline success feedback above export", async () => {
    let resolveImport;
    setupDataTabMocks(() => new Promise((r) => { resolveImport = r; }));
    const fileMock = mockNextFileInput();

    try {
      const rendered = render(() => <SettingsModal />);
      await waitFor(() => expect(rendered.getByText("settings.tabData", { exact: false })).toBeTruthy());
      fireEvent.click(rendered.getByText("settings.tabData", { exact: false }));
      flush();

      const select = rendered.getByTestId("import-source-select");
      select.value = "bw-json";
      fireEvent.change(select);
      flush();

      const importBtn = rendered.getByTestId("import-submit-btn");
      fireEvent.click(importBtn);

      await waitFor(() => expect(rendered.getByTestId("import-processing")).toBeTruthy());
      expect(select.disabled).toBe(true);
      expect(importBtn.disabled).toBe(true);
      expect(importBtn.querySelector("svg")).toBeTruthy();

      const exportHeading = rendered.getByText("settings.exportTitle", { exact: false });
      const processingEl = rendered.getByTestId("import-processing");
      expect(processingEl.compareDocumentPosition(exportHeading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

      await waitFor(() => expect(typeof resolveImport).toBe("function"));
      resolveImport(JSON.stringify({ imported: 123, skipped: 0 }));

      await waitFor(() => expect(rendered.queryByTestId("import-processing")).toBeNull());
      const feedbackEl = await rendered.findByTestId("import-feedback");
      expect(feedbackEl.textContent).toContain('settings.importSuccess({"imported":123})');
      expect(feedbackEl.compareDocumentPosition(exportHeading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
      expect(toastSuccessMock).toHaveBeenCalledWith('settings.importSuccess({"imported":123})');
      expect(select.disabled).toBe(false);

      // Selecting a new source clears previous feedback.
      select.value = "chrome-csv";
      fireEvent.change(select);
      flush();
      expect(rendered.queryByTestId("import-feedback")).toBeNull();
    } finally {
      fileMock.restore();
    }
  });

  it("renders inline error feedback inside the import section when import fails", async () => {
    setupDataTabMocks(() => Promise.reject(new Error("bad format")));
    const fileMock = mockNextFileInput();

    try {
      const rendered = render(() => <SettingsModal />);
      await waitFor(() => expect(rendered.getByText("settings.tabData", { exact: false })).toBeTruthy());
      fireEvent.click(rendered.getByText("settings.tabData", { exact: false }));
      flush();

      const select = rendered.getByTestId("import-source-select");
      select.value = "bw-json";
      fireEvent.change(select);
      flush();

      fireEvent.click(rendered.getByTestId("import-submit-btn"));

      const feedbackEl = await rendered.findByTestId("import-feedback");
      expect(feedbackEl.textContent).toContain("settings.importFailed");
      expect(toastErrorMock).toHaveBeenCalled();

      const exportHeading = rendered.getByText("settings.exportTitle", { exact: false });
      expect(feedbackEl.compareDocumentPosition(exportHeading) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    } finally {
      fileMock.restore();
    }
  });

  it("ssh agent toggle turns the device policy on through the reprompt", async () => {
    daemonMock.mockImplementation((action) => {
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m" }));
      }
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: false, auto_approve: false }));
      }
      return Promise.resolve("");
    });
    const { getByTestId } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByTestId("ssh-agent-toggle")).toBeTruthy());
    fireEvent.click(getByTestId("ssh-agent-toggle"));
    // Turning the agent on asks for the master password first.
    await waitFor(() => expect(repromptMock.show).toHaveBeenCalled());
    await repromptMock.show.mock.calls[0][0]("master-pw");
    await waitFor(() => {
      const calls = daemonMock.mock.calls.filter(([a]) => a === "agent.policy.set");
      expect(
        calls.some(([, payload]) =>
          payload === JSON.stringify({ enabled: true, master_password: "master-pw" })
        )
      ).toBe(true);
    });
  });

  it("ssh agent toggle turns the device policy off without a password", async () => {
    daemonMock.mockImplementation((action) => {
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m" }));
      }
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: true, auto_approve: false }));
      }
      return Promise.resolve("");
    });
    const { getByTestId } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByTestId("ssh-agent-toggle")).toBeTruthy());
    // Wait for the loaded policy to land in the UI, so the click turns
    // it OFF rather than on.
    await waitFor(() =>
      expect(getByTestId("ssh-agent-toggle").textContent).toContain("settings.enabled")
    );
    fireEvent.click(getByTestId("ssh-agent-toggle"));
    await waitFor(() => {
      const calls = daemonMock.mock.calls.filter(([a]) => a === "agent.policy.set");
      expect(calls.some(([, payload]) => payload === JSON.stringify({ enabled: false }))).toBe(true);
    });
    expect(repromptMock.show).not.toHaveBeenCalled();
  });

  it("ssh agent auto-approve toggle asks for the password when turning on", async () => {
    daemonMock.mockImplementation((action) => {
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m" }));
      }
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: true, auto_approve: false }));
      }
      return Promise.resolve("");
    });
    const { getByTestId } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByTestId("ssh-agent-auto-approve-toggle")).toBeTruthy());
    fireEvent.click(getByTestId("ssh-agent-auto-approve-toggle"));
    await waitFor(() => expect(repromptMock.show).toHaveBeenCalled());
    await repromptMock.show.mock.calls[0][0]("master-pw");
    await waitFor(() => {
      const calls = daemonMock.mock.calls.filter(([a]) => a === "agent.policy.set");
      expect(
        calls.some(([, payload]) =>
          payload === JSON.stringify({ auto_approve: true, master_password: "master-pw" })
        )
      ).toBe(true);
    });
  });
});

// Regression: the closeToTray signal setter once shadowed the imported
// setCloseToTray Tauri command, so toggling updated only the UI and the
// preference never persisted (close kept showing the Dock icon).
describe("SettingsModal close-to-tray persistence", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    desktopBridgeMocks.getDesktopPrefs.mockClear();
    desktopBridgeMocks.setCloseToTray.mockClear();
    desktopBridgeMocks.setRunInBackground.mockClear();
    desktopBridgeMocks.getDesktopPrefs.mockResolvedValue({ run_in_background: true, close_to_tray: false });
    globalThis.window.__baluardReprompt = repromptMock;
    repromptMock.show.mockClear();
    vaultMock.showSettingsModal.mockReturnValue(true);
    daemonMock.mockImplementation((action) => {
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: false, auto_approve: false }));
      }
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false }));
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      return Promise.resolve("");
    });
    // The tray toggles render on macOS only.
    Object.defineProperty(window.navigator, "userAgent", {
      value: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) jsdom",
      configurable: true,
    });
  });

  it("close-to-tray toggle invokes the Tauri command, not just the signal", async () => {
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("close-to-tray-toggle"));
    expect(toggle.textContent).toContain("settings.disabled");
    fireEvent.click(toggle);
    await waitFor(() => expect(desktopBridgeMocks.setCloseToTray).toHaveBeenCalledWith(true));
    expect(toggle.textContent).toContain("settings.enabled");
    expect(daemonMock.mock.calls.some(([a]) => a === "settings.set")).toBe(false);
  });

  it("cancelling the persist failure reverts the label", async () => {
    desktopBridgeMocks.setCloseToTray.mockRejectedValueOnce(new Error("write failed"));
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("close-to-tray-toggle"));
    fireEvent.click(toggle);
    // Optimistic flip, then revert once the persist rejects.
    await waitFor(() => expect(toggle.textContent).toContain("settings.enabled"));
    await waitFor(() => expect(toggle.textContent).toContain("settings.disabled"));
    expect(desktopBridgeMocks.setCloseToTray).toHaveBeenCalledWith(true);
  });
});

// Regression: the allow-screenshots toggle must reach the Tauri command
// (set_allow_screenshots), not just flip the local signal, and a persist
// failure must revert the label so the UI never lies about the stored pref.
describe("SettingsModal allow-screenshots persistence", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    desktopBridgeMocks.getDesktopPrefs.mockClear();
    desktopBridgeMocks.setAllowScreenshots.mockClear();
    desktopBridgeMocks.getDesktopPrefs.mockResolvedValue({ run_in_background: true, allow_screenshots: false });
    globalThis.window.__baluardReprompt = repromptMock;
    repromptMock.show.mockClear();
    vaultMock.showSettingsModal.mockReturnValue(true);
    daemonMock.mockImplementation((action) => {
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: false, auto_approve: false }));
      }
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false }));
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      return Promise.resolve("");
    });
  });

  it("starts Disabled from prefs and the toggle persists the opt-in", async () => {
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("allow-screenshots-toggle"));
    expect(toggle.textContent).toContain("settings.disabled");
    fireEvent.click(toggle);
    await waitFor(() => expect(desktopBridgeMocks.setAllowScreenshots).toHaveBeenCalledWith(true));
    expect(toggle.textContent).toContain("settings.enabled");
    expect(daemonMock.mock.calls.some(([a]) => a === "settings.set")).toBe(false);
  });

  it("starts Enabled when the stored pref allows screenshots", async () => {
    desktopBridgeMocks.getDesktopPrefs.mockResolvedValue({ run_in_background: true, allow_screenshots: true });
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("allow-screenshots-toggle"));
    await waitFor(() => expect(toggle.textContent).toContain("settings.enabled"));
  });

  it("toggling off sends false when the pref starts enabled", async () => {
    desktopBridgeMocks.getDesktopPrefs.mockResolvedValue({ run_in_background: true, allow_screenshots: true });
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("allow-screenshots-toggle"));
    await waitFor(() => expect(toggle.textContent).toContain("settings.enabled"));
    fireEvent.click(toggle);
    await waitFor(() => expect(desktopBridgeMocks.setAllowScreenshots).toHaveBeenCalledWith(false));
    expect(toggle.textContent).toContain("settings.disabled");
  });

  it("hides the row on Linux where the backend is a no-op", async () => {
    desktopBridgeMocks.getRenderState.mockResolvedValue({ linux: true });
    const { queryByTestId } = render(() => <SettingsModal />);
    await waitFor(() => expect(desktopBridgeMocks.getRenderState).toHaveBeenCalled());
    await waitFor(() => expect(queryByTestId("allow-screenshots-toggle")).toBeNull());
  });

  it("rolls the label back when persisting fails", async () => {
    desktopBridgeMocks.setAllowScreenshots.mockRejectedValueOnce(new Error("write failed"));
    const { getByTestId } = render(() => <SettingsModal />);
    const toggle = await waitFor(() => getByTestId("allow-screenshots-toggle"));
    fireEvent.click(toggle);
    await waitFor(() => expect(desktopBridgeMocks.setAllowScreenshots).toHaveBeenCalledWith(true));
    await waitFor(() => expect(toggle.textContent).toContain("settings.disabled"));
    expect(toastErrorMock).toHaveBeenCalled();
  });
});

describe("SettingsModal grouped sharing categories", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    vaultMock.showSettingsModal.mockReturnValue(true);
    daemonMock.mockImplementation((action) => {
      if (action === "agent.policy.get") {
        return Promise.resolve(JSON.stringify({ enabled: false, auto_approve: false }));
      }
      if (action === "settings.get") {
        return Promise.resolve(JSON.stringify({ vault_timeout: "15m", fetch_favicons: false }));
      }
      if (action === "vault.avatar.get") return Promise.resolve("");
      if (action === "vault.pin_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      if (action === "vault.biometric_status") return Promise.resolve(JSON.stringify({ enabled: false }));
      return Promise.resolve("");
    });
  });

  it("groups Shared Vaults and Direct sharing in the sidebar with sub-tabs inside", async () => {
    const { getByTestId, queryByTestId } = render(() => <SettingsModal />);
    await waitFor(() => expect(getByTestId("settings-tab-shared-vaults")).toBeTruthy());
    expect(getByTestId("settings-tab-direct-sharing")).toBeTruthy();
    // Sub-tabs do not clutter the top-level sidebar before opening their category.
    expect(queryByTestId("settings-tab-people")).toBeNull();
    expect(queryByTestId("settings-tab-collections")).toBeNull();
    expect(queryByTestId("settings-tab-groups")).toBeNull();
    expect(queryByTestId("settings-tab-space")).toBeNull();
    expect(queryByTestId("settings-tab-contacts")).toBeNull();
    expect(queryByTestId("settings-tab-outboxes")).toBeNull();

    fireEvent.click(getByTestId("settings-tab-shared-vaults"));
    flush();
    const peopleTab = getByTestId("settings-tab-people");
    const collectionsTab = getByTestId("settings-tab-collections");
    const groupsTab = getByTestId("settings-tab-groups");
    const spaceTab = getByTestId("settings-tab-space");
    expect(peopleTab.getAttribute("aria-selected")).toBe("true");
    expect(peopleTab.getAttribute("tabindex")).toBe("0");
    expect(peopleTab.getAttribute("aria-controls")).toBe("settings-tabpanel-people");
    expect(collectionsTab.getAttribute("aria-selected")).toBe("false");
    expect(collectionsTab.getAttribute("tabindex")).toBe("-1");
    expect(document.getElementById("settings-tabpanel-people")?.getAttribute("role")).toBe("tabpanel");
    expect(getByTestId("people-tab")).toBeTruthy();

    fireEvent.keyDown(peopleTab, { key: "ArrowRight" });
    flush();
    expect(collectionsTab.getAttribute("aria-selected")).toBe("true");
    expect(getByTestId("collections-tab")).toBeTruthy();

    // Switching away and back preserves the selected sub-tab.
    fireEvent.click(getByTestId("settings-tab-general"));
    flush();
    fireEvent.click(getByTestId("settings-tab-shared-vaults"));
    flush();
    expect(getByTestId("collections-tab")).toBeTruthy();
    expect(getByTestId("settings-tab-collections").getAttribute("aria-selected")).toBe("true");

    fireEvent.click(getByTestId("settings-tab-groups"));
    flush();
    expect(getByTestId("groups-tab")).toBeTruthy();

    fireEvent.click(getByTestId("settings-tab-space"));
    flush();
    expect(getByTestId("space-tab")).toBeTruthy();

    fireEvent.click(getByTestId("settings-tab-direct-sharing"));
    flush();
    expect(getByTestId("settings-tab-contacts").getAttribute("aria-selected")).toBe("true");
    expect(getByTestId("settings-tab-outboxes").getAttribute("aria-selected")).toBe("false");
    expect(getByTestId("contacts-tab")).toBeTruthy();

    fireEvent.keyDown(getByTestId("settings-tab-contacts"), { key: "ArrowRight" });
    flush();
    expect(getByTestId("outboxes-tab")).toBeTruthy();
  });
});
