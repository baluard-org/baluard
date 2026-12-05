// LoginScreen hardware-seal failure routing.
//
// When the vault is chip-guarded and the chip binding is gone (phone
// restore, TPM clear, board swap), unlock fails with a hardware error. The
// card must surface a persistent pointer to the phrase-recovery flow, not
// just a vanishing toast: the recovery screen is otherwise reachable only
// from the first-run welcome link, which bricks restored devices.
import { describe, test, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, cleanup } from "@solidjs/testing-library";
import { fireEvent } from "@solidjs/testing-library";
import { createSignal } from "solid-js";

const authState = {
  status: "locked",
  switchTarget: null,
  lastUnlockError: null,
};

const authMock = {
  status: () => authState.status,
  activeVault: () => null,
  lastUnlockError: () => authState.lastUnlockError,
  switchTarget: () => authState.switchTarget,
  setSwitchTarget: vi.fn(),
  biometricAvailable: createSignal(false)[0],
  pinAvailable: () => false,
  keyringHint: () => null,
  refreshBiometric: vi.fn(),
  refreshPin: vi.fn(),
  refreshActiveVault: vi.fn(),
  setLoginPasswordRef: vi.fn(),
  setStatus: vi.fn(),
  unlock: vi.fn(),
  finishQuickUnlock: vi.fn(),
};

const switcherMock = {
  activeSlug: () => "baluard-x",
  switchTo: vi.fn(),
  vaultsLoaded: () => true,
  vaults: () => [{ slug: "baluard-x", display_name: "X" }],
};

vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => authMock,
}));
vi.mock("../context/VaultSwitcherContext.jsx", () => ({
  useVaultSwitcher: () => switcherMock,
}));
vi.mock("../lib/biometry.js", () => ({
  biometryAvailable: vi.fn(() => Promise.resolve(false)),
  biometryPrompt: vi.fn(),
}));
vi.mock("../lib/daemon.js", () => ({
  daemon: vi.fn(() => Promise.resolve("{}")),
  getRenderState: vi.fn(() => Promise.resolve({ linux: false, recovery: false })),
  getPendingAgentSummary: vi.fn(() => Promise.resolve(null)),
}));
vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k) => k, locale: () => "en", setLocale: vi.fn() }),
  I18nProvider: (props) => props.children,
}));
vi.mock("../context/toastSignal.js", () => ({
  toast: vi.fn(),
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  toastWarning: vi.fn(),
  dismiss: vi.fn(),
  toasts: { length: 0 },
}));
vi.mock("../components/VaultSwitcher.jsx", () => ({ default: () => null }));
vi.mock("../components/BridgeUnlockBanner.jsx", () => ({ default: () => null }));
vi.mock("../components/ThemeToggleFloating.jsx", () => ({ default: () => null }));
vi.mock("../components/CopyButton.jsx", () => ({ default: () => null }));
vi.mock("../components/OpenSharedModal.jsx", () => ({ default: () => null }));
vi.mock("../components/LegacyContactOpen.jsx", () => ({ default: () => null }));

import LoginScreen from "../components/LoginScreen.jsx";

afterEach(() => {
  cleanup();
});

beforeEach(() => {
  vi.clearAllMocks();
  authState.status = "locked";
  authState.switchTarget = null;
  authState.lastUnlockError = null;
  authMock.setStatus.mockClear();
});

describe("LoginScreen hardware-seal recovery routing", () => {
  test("chip failure shows the recovery notice and routes to the recover flow", async () => {
    // The daemon's Display for VaultError::HardwareUnavailable, as
    // sanitizeError would hand it to the screen.
    authMock.unlock.mockImplementation(async () => {
      authState.lastUnlockError =
        "vault error: this vault is guarded by this device's security chip and the chip is unavailable";
      return false;
    });

    render(() => <LoginScreen />);

    fireEvent.click(screen.getByTestId("login-unlock"));

    await waitFor(() =>
      expect(screen.getByTestId("login-chip-notice")).toBeTruthy(),
    );
    expect(
      screen.getByTestId("login-chip-notice").textContent,
    ).toContain("errors.hardwareUnavailable");

    fireEvent.click(screen.getByTestId("login-chip-recover"));
    expect(authMock.setStatus).toHaveBeenCalledWith("recover");
  });

  test("a security-key error never shows the chip notice (its copy says plug the key in)", async () => {
    // The daemon's Display for a missing tap key; isNonAuthUnlockError
    // keeps the typed password, but the chip notice must not open.
    authMock.unlock.mockImplementation(async () => {
      authState.lastUnlockError = "vault error: no security key is plugged in";
      return false;
    });

    render(() => <LoginScreen />);

    fireEvent.click(screen.getByTestId("login-unlock"));

    await waitFor(() => expect(authMock.unlock).toHaveBeenCalledTimes(1));
    expect(screen.queryByTestId("login-chip-notice")).toBeNull();
  });

  test("a wrong password never shows the chip notice", async () => {
    authMock.unlock.mockImplementation(async () => {
      authState.lastUnlockError = "vault error: authentication tag mismatch";
      return false;
    });

    render(() => <LoginScreen />);

    fireEvent.click(screen.getByTestId("login-unlock"));

    await waitFor(() =>
      expect(authMock.unlock).toHaveBeenCalledTimes(1),
    );
    expect(screen.queryByTestId("login-chip-notice")).toBeNull();
    expect(authMock.setStatus).not.toHaveBeenCalledWith("recover");
  });
});
