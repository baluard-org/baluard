import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, waitFor, cleanup } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k) => k, locale: () => "en", setLocale: vi.fn() }),
  I18nProvider: (props) => props.children,
}));

const daemonMock = vi.fn(() => Promise.resolve("{}"));
vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
  showWindow: vi.fn(() => Promise.resolve()),
  getDesktopPrefs: vi.fn(() =>
    Promise.resolve({
      run_in_background: true,
      close_to_tray: false,
      start_hidden: false,
      allow_screenshots: false,
    }),
  ),
  setAllowScreenshots: vi.fn(() => Promise.resolve()),
  setRunInBackground: vi.fn(() => Promise.resolve()),
  setCloseToTray: vi.fn(() => Promise.resolve()),
  setStartHidden: vi.fn(() => Promise.resolve()),
  getRenderState: vi.fn(() => Promise.resolve({ linux: false })),
  setCompatibleRendering: vi.fn(() => Promise.resolve()),
}));

vi.mock("@tauri-apps/plugin-autostart", () => ({
  isEnabled: vi.fn(() => Promise.resolve(false)),
  enable: vi.fn(() => Promise.resolve()),
  disable: vi.fn(() => Promise.resolve()),
}));

vi.mock("../lib/biometry.js", () => ({ biometryAvailable: vi.fn().mockResolvedValue(false) }));

vi.mock("../context/themeSignal.js", () => ({
  theme: () => "system",
  setTheme: vi.fn(),
}));

const [showSettingsSig, setShowSettingsSig] = createSignal(true);
const [settingsTargetSig, setSettingsTargetSig] = createSignal(null);

vi.mock("../context/VaultContext.jsx", () => ({
  useVault: () => ({
    showSettingsModal: showSettingsSig,
    setShowSettingsModal: setShowSettingsSig,
    settingsTarget: settingsTargetSig,
    setSettingsTarget: setSettingsTargetSig,
    setRunInBackgroundPref: vi.fn(),
    refreshProfile: vi.fn().mockResolvedValue(undefined),
    refreshCiphers: vi.fn().mockResolvedValue(undefined),
  }),
  VaultContext: { Provider: (p) => p.children },
}));

vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => ({ signOut: vi.fn() }),
  AuthContext: { Provider: (p) => p.children },
}));

vi.mock("../context/toastSignal.js", () => ({
  toast: vi.fn(),
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  toastWarning: vi.fn(),
  toasts: { length: 0 },
}));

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

import SettingsModal from "../components/SettingsModal.jsx";

describe("SettingsModal settingsTarget deep links", () => {
  beforeEach(() => {
    setShowSettingsSig(true);
    setSettingsTargetSig(null);
    daemonMock.mockReset();
    daemonMock.mockResolvedValue("{}");
  });

  afterEach(() => {
    cleanup();
  });

  it("expands advanced details, highlights ssh-agent row, and focuses its toggle", async () => {
    const { getByTestId } = render(() => <SettingsModal />);
    setSettingsTargetSig({
      tab: "general",
      settingId: "ssh-agent",
      expandAdvanced: true,
      focusSelector: '[data-testid="ssh-agent-toggle"]',
    });
    flush();

    await waitFor(() => {
      expect(getByTestId("settings-advanced-details").open).toBe(true);
      const row = document.querySelector('[data-setting-id="ssh-agent"]');
      expect(row?.classList.contains("palette-target-highlight")).toBe(true);
      expect(document.activeElement).toBe(getByTestId("ssh-agent-toggle"));
    });
    expect(settingsTargetSig()).toBeNull();
  });

  it("switches to a nested subtab inside shared-vaults", async () => {
    const { getByTestId } = render(() => <SettingsModal />);
    setSettingsTargetSig({
      tab: "shared-vaults",
      subTab: "groups",
      settingId: "shared-groups",
    });
    flush();

    await waitFor(() => {
      expect(getByTestId("groups-tab")).toBeTruthy();
    });
  });

  it("no-ops cleanly when targeting a platform-gated row absent from DOM", async () => {
    const { getByTestId } = render(() => <SettingsModal />);
    setSettingsTargetSig({
      tab: "general",
      settingId: "compatible-rendering",
      expandAdvanced: true,
    });
    flush();

    await waitFor(() => {
      expect(getByTestId("settings-advanced-details").open).toBe(true);
      expect(document.querySelector('[data-setting-id="compatible-rendering"]')).toBeNull();
    });
    expect(settingsTargetSig()).toBeNull();
  });
});
