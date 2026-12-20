import { describe, expect, it, vi, beforeEach, afterEach } from "vitest";
import { render, screen, cleanup } from "@solidjs/testing-library";

const { updaterStatus, invoke, daemonMock, slugSignal, openUrlMock } = await vi.hoisted(async () => {
  const solid = await import("solid-js");
  const [slug, _setSlug] = solid.createSignal("personal");
  return {
    updaterStatus: vi.fn(),
    invoke: vi.fn(),
    daemonMock: vi.fn(),
    slugSignal: slug,
    openUrlMock: vi.fn().mockResolvedValue(undefined),
  };
});

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: (...a) => openUrlMock(...a),
}));

vi.mock("../lib/update.js", () => ({
  updaterStatus: (...a) => updaterStatus(...a),
}));

vi.mock("@tauri-apps/api/core", () => ({
  invoke: (...a) => invoke(...a),
}));

vi.mock("../lib/daemon.js", () => ({ daemon: (...a) => daemonMock(...a) }));

vi.mock("../context/VaultSwitcherContext.jsx", () => ({
  useVaultSwitcher: () => ({ activeSlug: () => slugSignal() }),
}));

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (key) => key }),
}));

import AboutTab from "../components/AboutTab.jsx";

describe("AboutTab", () => {
  beforeEach(() => {
    updaterStatus.mockReset();
    invoke.mockReset();
    daemonMock.mockReset();
    openUrlMock.mockReset();
    openUrlMock.mockResolvedValue(undefined);
    daemonMock.mockResolvedValue(JSON.stringify({ verdict: "up_to_date", hasRemote: false }));
  });
  afterEach(() => cleanup());

  it("shows the installed version once the status lands", async () => {
    updaterStatus.mockResolvedValue({ configured: true, channel: "stable", version: "0.5.2" });
    render(() => <AboutTab />);
    await screen.findByText("Baluard v0.5.2");
    expect(screen.getByText("settings.aboutTitle")).toBeTruthy();
  });

  it("keeps rendering without a version when the status call fails", async () => {
    updaterStatus.mockRejectedValue(new Error("boom"));
    render(() => <AboutTab />);
    expect(screen.getByText("settings.aboutTitle")).toBeTruthy();
    expect(screen.queryByText(/Baluard v/)).toBeNull();
  });

  it("shows the running daemon version next to the app version", async () => {
    updaterStatus.mockResolvedValue({ version: "0.5.2" });
    invoke.mockResolvedValue({ version: "0.7.4", expected: "0.7.4", matches: true });
    render(() => <AboutTab />);
    await screen.findByText("Baluard v0.5.2");
    expect(screen.getByTestId("about-daemon").textContent).toBe("settings.aboutDaemon v0.7.4");
  });

  it("hides the daemon line when the daemon does not answer", async () => {
    updaterStatus.mockResolvedValue({ version: "0.5.2" });
    invoke.mockRejectedValue(new Error("no daemon"));
    render(() => <AboutTab />);
    await screen.findByText("Baluard v0.5.2");
    expect(screen.queryByTestId("about-daemon")).toBeNull();
  });

  it("hides the daemon line on an empty handshake version", async () => {
    updaterStatus.mockResolvedValue({ version: "0.5.2" });
    invoke.mockResolvedValue({ version: "", expected: "0.7.4", matches: false });
    render(() => <AboutTab />);
    await screen.findByText("Baluard v0.5.2");
    expect(screen.queryByTestId("about-daemon")).toBeNull();
  });

  it("mounts vault diagnostics under the advanced heading", async () => {
    updaterStatus.mockResolvedValue({ version: "0.5.2" });
    invoke.mockResolvedValue({ version: "0.7.4", expected: "0.7.4", matches: true });
    render(() => <AboutTab />);
    await screen.findByText("settings.aboutAdvanced");
    expect(screen.getByText("diag.title")).toBeTruthy();
    await vi.waitFor(() => expect(daemonMock).toHaveBeenCalledWith("sync.diagnostics", "", "personal"));
  });

  it("renders a clickable project URL link", async () => {
    updaterStatus.mockResolvedValue({ version: "0.5.2" });
    invoke.mockResolvedValue({ version: "0.7.4", expected: "0.7.4", matches: true });
    render(() => <AboutTab />);
    const link = await screen.findByRole("link", { name: "https://baluard.app" });
    expect(link.getAttribute("href")).toBe("https://baluard.app");
    link.click();
    expect(openUrlMock).toHaveBeenCalledWith("https://baluard.app");
  });
});
