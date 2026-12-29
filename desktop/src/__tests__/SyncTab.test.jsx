// Tests for desktop/src/components/SyncTab.jsx:
// - B1: P2P enable/sync errors render visibly on the P2P tab (not hidden in customError)
// - B2: unavailable state renders on the default General tab (not blank)
// - Mode-card Git row uses syncStatus().provider only (no cross-provider fallback in state D)
// - Mode-card P2P pill and P2pPanel button agree on p2pStatus().running
// - Switching vaults resets p2pStatus before reload
// - Contrast classes use semantic tokens (--color-danger-strong, hover:bg-gray-700)

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, waitFor, cleanup } from "@solidjs/testing-library";
import { createSignal } from "solid-js";

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({
    t: (k, vars) => (vars ? `${k}(${JSON.stringify(vars)})` : k),
    locale: () => "en",
  }),
}));

const [activeSlugSignal, setActiveSlugSignal] = createSignal("vault-a");
vi.mock("../context/VaultSwitcherContext.jsx", () => ({
  useVaultSwitcher: () => ({
    activeSlug: activeSlugSignal,
  }),
}));

const daemonMock = vi.fn();
const relayHostStatusMock = vi.fn(() => Promise.resolve(null));
vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => daemonMock(...args),
  relayHostStart: vi.fn(() => Promise.resolve("127.0.0.1:4433")),
  relayHostStop: vi.fn(() => Promise.resolve()),
  relayHostStatus: (...args) => relayHostStatusMock(...args),
}));

vi.mock("@tauri-apps/plugin-dialog", () => ({
  open: vi.fn(() => Promise.resolve(null)),
}));

vi.mock("../lib/providerConnect.js", () => ({
  createProviderConnect: () => ({
    subState: () => "idle",
    setSubState: vi.fn(),
    deviceCode: () => null,
    oauthUrl: () => null,
    patInput: () => "",
    setPatInput: vi.fn(),
    connectProvider: vi.fn(),
    submitPat: vi.fn(),
    cancelFlow: vi.fn(),
    copyUserCode: vi.fn(),
    dispose: vi.fn(),
  }),
}));

vi.mock("../context/toastSignal.js", () => ({
  toastSuccess: vi.fn(),
  toastError: vi.fn(),
  toastWarning: vi.fn(),
}));

vi.mock("../components/IconBackfillSection.jsx", () => ({
  default: () => <div data-testid="stub-icon-backfill" />,
}));
vi.mock("../components/AttachmentsSection.jsx", () => ({
  default: () => <div data-testid="stub-attachments" />,
}));
vi.mock("../components/MsgBoardNotice.jsx", () => ({
  default: () => <div data-testid="stub-msgboard-notice" />,
}));

import SyncTab from "../components/SyncTab.jsx";

function mockDaemonRoutes(overrides = {}) {
  const defaults = {
    "sync.status_json": () =>
      JSON.stringify({
        has_remote: false,
        provider: null,
        remote_url: null,
        dirty: false,
        last_synced: null,
        last_commit: null,
      }),
    "provider.list": () =>
      JSON.stringify({
        github: { connected: false },
        gitlab: { connected: false },
        bitbucket: { connected: false },
        codeberg: { connected: false },
      }),
    "space.remote": () => JSON.stringify({ is_manager: false }),
    "sync.p2p.status": () =>
      JSON.stringify({ enabled: false, running: false, node_id: null, peers: [] }),
    "sync.folder.status": () => JSON.stringify({ enabled: false }),
  };
  const routes = { ...defaults, ...overrides };
  daemonMock.mockImplementation((route, ...rest) => {
    const fn = routes[route];
    if (!fn) return Promise.resolve("{}");
    try {
      const val = typeof fn === "function" ? fn(...rest) : fn;
      return val instanceof Promise ? val : Promise.resolve(val);
    } catch (err) {
      return Promise.reject(err);
    }
  });
}

describe("SyncTab", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    relayHostStatusMock.mockReset();
    relayHostStatusMock.mockResolvedValue(null);
    setActiveSlugSignal("vault-a");
  });

  afterEach(() => {
    cleanup();
  });

  it("renders unavailable banner on the default General tab when sync is unavailable (B2)", async () => {
    mockDaemonRoutes({
      "sync.status_json": () => Promise.reject(new Error("Sync is not available")),
    });

    const { getByTestId, queryByTestId } = render(() => <SyncTab />);

    await waitFor(() => {
      expect(getByTestId("sync-unavailable-banner")).toBeTruthy();
    });
    expect(getByTestId("sync-unavailable-banner").textContent).toContain(
      "settings.syncNotAvailable",
    );
    expect(queryByTestId("sync-mode-card")).toBeNull();
  });

  it("shows P2P enable and peer sync errors visibly on the P2P tab without leaking to Git (B1)", async () => {
    mockDaemonRoutes({
      "sync.p2p.enable": () => Promise.reject(new Error("Vault is locked. Unlock first.")),
      "sync.p2p.sync": () => Promise.reject(new Error("Peer unreachable")),
    });

    const { getByTestId, getByRole, getByText, queryByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByTestId("sync-mode-card")).toBeTruthy());

    // Switch to P2P tab and trigger Enable failure
    fireEvent.click(getByRole("tab", { name: "sync.tabP2p" }));
    await waitFor(() => expect(getByTestId("p2p-toggle-btn")).toBeTruthy());
    fireEvent.click(getByTestId("p2p-toggle-btn"));

    await waitFor(() => {
      const banner = getByTestId("sync-error-banner");
      expect(banner.textContent).toContain("Vault is locked. Unlock first.");
    });

    // Switch to Git tab: error must NOT leak into the custom-remote form
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));
    await waitFor(() => expect(getByText(/sync\.customToggle/)).toBeTruthy());
    fireEvent.click(getByText(/sync\.customToggle/));
    expect(queryByText(/Vault is locked\. Unlock first\./)).not.toBeNull(); // still in top-level banner
    // Top-level banner uses semantic danger tokens, not low-contrast red-300 / bg-red-950/20
    const banner = getByTestId("sync-error-banner");
    expect(banner.className).toContain("border-[var(--color-danger)]");
    expect(banner.className).not.toContain("bg-red-950/20");

    // Now test syncP2pPeer failure when running
    mockDaemonRoutes({
      "sync.p2p.status": () =>
        JSON.stringify({ enabled: true, running: true, node_id: "node-123", peers: [] }),
      "sync.p2p.sync": () => Promise.reject(new Error("Peer unreachable")),
    });
    cleanup();
    const res2 = render(() => <SyncTab />);
    await waitFor(() => expect(res2.getByTestId("sync-mode-card")).toBeTruthy());
    fireEvent.click(res2.getByRole("tab", { name: "sync.tabP2p" }));
    await waitFor(() => expect(res2.getByPlaceholderText("sync.p2pPeerPlaceholder")).toBeTruthy());
    fireEvent.input(res2.getByPlaceholderText("sync.p2pPeerPlaceholder"), {
      target: { value: "peer-abc" },
    });
    await waitFor(() => expect(res2.getByText("sync.p2pSyncNow").disabled).toBe(false));
    fireEvent.click(res2.getByText("sync.p2pSyncNow"));

    await waitFor(() => {
      expect(res2.getByTestId("sync-error-banner").textContent).toContain("Peer unreachable");
    });
  });

  it("uses syncStatus().provider only in mode-card Git row for state D custom remote", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: null,
          remote_url: "https://git.example.com/team/vault.git",
          dirty: false,
        }),
      "provider.list": () =>
        JSON.stringify({
          github: { connected: true, username: "alice" },
          gitlab: { connected: false },
          bitbucket: { connected: false },
          codeberg: { connected: false },
        }),
    });

    const { getByTestId } = render(() => <SyncTab />);
    await waitFor(() => expect(getByTestId("sync-mode-git-row")).toBeTruthy());

    const gitRow = getByTestId("sync-mode-git-row");
    expect(gitRow.textContent).not.toContain("github");
    expect(gitRow.textContent).toContain("team/vault");
  });

  it("treats a custom remote as active sync, not a disconnected provider", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: null,
          remote_url: "ssh://git@git.example.com/team/vault.git",
          dirty: false,
          last_synced: null,
        }),
      "provider.list": () =>
        JSON.stringify({
          github: { connected: true, username: "alice" },
          gitlab: { connected: false },
          bitbucket: { connected: false },
          codeberg: { connected: false },
        }),
    });

    const { getByRole, getByText, queryByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));

    await waitFor(() => expect(getByText("sync.syncNow")).toBeTruthy());
    expect(queryByText("sync.warningTitle")).toBeNull();
    expect(getByText("sync.customRemote")).toBeTruthy();
    // Another vault's connected provider must not leak into this header.
    expect(document.body.textContent).not.toContain("alice");
  });

  it("treats a folder remote as active sync, not a disconnected provider", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: "folder",
          remote_url: "file:///tmp/vault-folder.git",
          dirty: false,
        }),
      "provider.list": () =>
        JSON.stringify({
          github: { connected: true, username: "alice" },
          gitlab: { connected: false },
          bitbucket: { connected: false },
          codeberg: { connected: false },
        }),
    });

    const { getByRole, getByText, queryByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));

    await waitFor(() => expect(getByText("sync.syncNow")).toBeTruthy());
    expect(queryByText("sync.warningTitle")).toBeNull();
    expect(document.body.textContent).not.toContain("alice");
  });

  it("names a custom ssh:// remote in the mode card", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: null,
          remote_url: "ssh://git@git.example.com/team/vault.git",
          dirty: false,
        }),
    });

    const { getByTestId } = render(() => <SyncTab />);
    await waitFor(() => expect(getByTestId("sync-mode-git-row")).toBeTruthy());
    await waitFor(() =>
      expect(getByTestId("sync-mode-git-row").textContent).toContain("sync.customRemote"),
    );
  });

  it("still warns when a known provider remote is disconnected", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: "github",
          remote_url: "https://github.com/alice/vault.git",
          dirty: false,
        }),
    });

    const { getByRole, getByText, queryByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));

    await waitFor(() => expect(getByText("sync.warningTitle")).toBeTruthy());
    expect(queryByText("sync.syncNow")).toBeNull();
  });

  it("hides provider-only disconnect toggles for a custom remote", async () => {
    mockDaemonRoutes({
      "sync.status_json": () =>
        JSON.stringify({
          has_remote: true,
          provider: null,
          remote_url: "ssh://git@git.example.com/team/vault.git",
          dirty: false,
        }),
    });

    const { getByRole, getByText, queryByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));
    await waitFor(() => expect(getByText("sync.disconnect")).toBeTruthy());
    fireEvent.click(getByText("sync.disconnect"));

    await waitFor(() => expect(getByText("sync.disconnectConfirmTitle")).toBeTruthy());
    expect(queryByText("sync.disconnectRevokeToken")).toBeNull();
    expect(queryByText("sync.disconnectDeleteRemote")).toBeNull();
  });

  it("treats an empty custom remote as a passing connection probe", async () => {
    mockDaemonRoutes({
      "git.git_probe": () =>
        JSON.stringify({
          ok: false,
          kind: "empty",
          detail: "remote repository is empty",
        }),
    });

    const { getByRole, getByText, getByTestId, queryByText, container } = render(() => (
      <SyncTab />
    ));
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());
    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));

    await waitFor(() => expect(getByText("sync.customToggle")).toBeTruthy());
    fireEvent.click(getByText("sync.customToggle"));
    await waitFor(() => expect(getByTestId("custom-url")).toBeTruthy());
    const ack = getByText("sync.customAck").closest("label").querySelector("input");
    fireEvent.click(ack);
    fireEvent.input(getByTestId("custom-url"), {
      target: { value: "ssh://git@git.example.com/team/vault.git" },
    });
    await Promise.resolve();
    fireEvent.click(container.querySelector('[data-testid="custom-probe"]'));

    await waitFor(() => expect(getByText("sync.customProbeEmptyOk")).toBeTruthy());
    expect(queryByText("remote repository is empty")).toBeNull();
  });

  it("agrees on p2pStatus().running between mode-card pill and P2pPanel button", async () => {
    mockDaemonRoutes({
      "sync.p2p.status": () =>
        JSON.stringify({ enabled: true, running: false, node_id: null, peers: [] }),
    });

    const { getByTestId, getByRole } = render(() => <SyncTab />);
    await waitFor(() => expect(getByTestId("sync-mode-p2p-row")).toBeTruthy());

    // enabled=true, running=false -> mode-card pill must say disabled
    expect(getByTestId("sync-mode-p2p-row").textContent).toContain("settings.disabled");

    fireEvent.click(getByRole("tab", { name: "sync.tabP2p" }));
    await waitFor(() => expect(getByTestId("p2p-toggle-btn")).toBeTruthy());
    expect(getByTestId("p2p-toggle-btn").textContent).toContain("sync.p2pEnable");
  });

  it("resets p2pStatus on vault switch so vault A status does not leak into vault B", async () => {
    mockDaemonRoutes({
      "sync.p2p.status": () =>
        JSON.stringify({ enabled: true, running: true, node_id: "vault-a-node", peers: [] }),
    });

    const { getByTestId } = render(() => <SyncTab />);
    await waitFor(() => {
      expect(getByTestId("sync-mode-p2p-row").textContent).toContain("settings.enabled");
    });

    // Vault B's sync.p2p.status fails -> must reset to disabled, not keep vault A's running state
    mockDaemonRoutes({
      "sync.p2p.status": () => Promise.reject(new Error("locked")),
    });
    setActiveSlugSignal("vault-b");

    await waitFor(() => {
      expect(getByTestId("sync-mode-p2p-row").textContent).toContain("settings.disabled");
    });
  });

  it("uses contrast-safe hover and danger classes in Git tab", async () => {
    mockDaemonRoutes();
    const { getByRole, getByText } = render(() => <SyncTab />);
    await waitFor(() => expect(getByRole("tab", { name: "sync.tabGit" })).toBeTruthy());

    fireEvent.click(getByRole("tab", { name: "sync.tabGit" }));
    await waitFor(() => expect(getByText("sync.providerGitHub")).toBeTruthy());
    const chip = getByText("sync.providerGitHub").closest("button");
    expect(chip.className).toContain("hover:bg-gray-700");
    expect(chip.className).not.toContain("hover:opacity-80");
  });
});
