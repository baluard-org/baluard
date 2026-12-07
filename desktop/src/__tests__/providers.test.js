import { describe, test, expect, vi, beforeEach } from "vitest";

const mockDaemon = vi.fn();
const mockOpenUrl = vi.fn();

vi.mock("../lib/daemon.js", () => ({
  daemon: (...args) => mockDaemon(...args),
}));

vi.mock("@tauri-apps/plugin-opener", () => ({
  openUrl: (...args) => mockOpenUrl(...args),
}));

import { providerLabel } from "../lib/providers.js";
import { createProviderConnect } from "../lib/providerConnect.js";

const t = (key) => key;

beforeEach(() => {
  mockDaemon.mockReset();
  mockOpenUrl.mockReset();
});

describe("providerLabel", () => {
  test("resolves all four supported providers", () => {
    expect(providerLabel(t, "github")).toBe("sync.providerGitHub");
    expect(providerLabel(t, "gitlab")).toBe("sync.providerGitLab");
    expect(providerLabel(t, "bitbucket")).toBe("sync.providerBitbucket");
    expect(providerLabel(t, "codeberg")).toBe("sync.providerCodeberg");
  });
});

describe("createProviderConnect", () => {
  test("routes bitbucket to web-oauth when provider.list is unavailable", async () => {
    const updates = [];
    mockDaemon.mockImplementation(async (action) => {
      if (action === "provider.status") throw new Error("not connected");
      if (action === "provider.list") throw new Error("unavailable");
      if (action === "provider.oauth_start_web") {
        return JSON.stringify({ auth_url: "https://bitbucket.org/site/oauth2/authorize?x=1" });
      }
      if (action === "provider.oauth_status_web") {
        return JSON.stringify({ status: "success", username: "bb-user" });
      }
      throw new Error(`unexpected action: ${action}`);
    });

    const conn = createProviderConnect({
      t,
      onUpdate: (u) => updates.push(u),
    });

    vi.useFakeTimers();
    const pending = conn.connect("bitbucket");
    await vi.advanceTimersByTimeAsync(2000);
    const result = await pending;
    vi.useRealTimers();

    expect(result).toEqual({ username: "bb-user" });
    expect(mockOpenUrl).toHaveBeenCalledWith(
      "https://bitbucket.org/site/oauth2/authorize?x=1",
    );
    expect(updates.some((u) => u.phase === "web-oauth")).toBe(true);
    conn.dispose();
  });

  test("routes bitbucket API token fallback through provider.connect_pat", async () => {
    mockDaemon.mockImplementation(async (action, payload) => {
      if (action === "provider.connect_pat") {
        const parsed = JSON.parse(payload);
        expect(parsed).toEqual({
          provider: "bitbucket",
          token: "alice@example.com:bb-secret",
        });
        return JSON.stringify({ status: "success", username: "alice" });
      }
      throw new Error(`unexpected action: ${action}`);
    });

    const conn = createProviderConnect({ t });
    const result = await conn.connect("bitbucket", {
      pat: "alice@example.com:bb-secret",
    });
    expect(result).toEqual({ username: "alice" });
    conn.dispose();
  });

  test("surfaces error status when bitbucket web-oauth fails and respects provider.list auth_method", async () => {
    mockDaemon.mockImplementation(async (action) => {
      if (action === "provider.status") throw new Error("not connected");
      if (action === "provider.list") {
        return JSON.stringify([
          { id: "bitbucket", label: "Bitbucket", auth_method: "web-oauth" },
        ]);
      }
      if (action === "provider.oauth_start_web") {
        return JSON.stringify({ auth_url: "https://bitbucket.org/site/oauth2/authorize?x=2" });
      }
      if (action === "provider.oauth_status_web") {
        return JSON.stringify({ status: "error", message: "access_denied" });
      }
      throw new Error(`unexpected action: ${action}`);
    });

    const conn = createProviderConnect({ t });
    vi.useFakeTimers();
    const pending = conn.connect("bitbucket");
    const assertion = expect(pending).rejects.toThrow("sync.webOAuthError");
    await vi.advanceTimersByTimeAsync(2000);
    await assertion;
    vi.useRealTimers();
    conn.dispose();
  });
});
