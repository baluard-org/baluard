import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, waitFor, fireEvent, cleanup } from "@solidjs/testing-library";

const mocks = vi.hoisted(() => ({
  daemon: vi.fn(),
}));

vi.mock("../lib/daemon.js", () => ({
  daemon: mocks.daemon,
}));

import { I18nProvider } from "../i18n/index.jsx";
import AuditSettingsSection from "../components/AuditSettingsSection.jsx";

describe("AuditSettingsSection", () => {
  beforeEach(() => {
    cleanup();
    const store = new Map();
    Object.defineProperty(globalThis, "localStorage", {
      configurable: true,
      value: {
        getItem: (k) => store.get(k) ?? null,
        setItem: (k, v) => store.set(k, String(v)),
        removeItem: (k) => store.delete(k),
        clear: () => store.clear(),
      },
    });
    mocks.daemon.mockReset();
  });

  it("loads disabled unconfigured state by default", async () => {
    mocks.daemon.mockResolvedValueOnce(
      JSON.stringify({ enabled: false, configured: false, queued_events: 0 }),
    );
    const utils = render(
      <I18nProvider>
        <AuditSettingsSection />
      </I18nProvider>,
    );
    await waitFor(() => {
      expect(utils.getByTestId("audit-status-badge").textContent).toBe("Not configured");
    });
    expect(utils.getByTestId("audit-enabled").checked).toBe(false);
    expect(utils.getByTestId("audit-queued").textContent).toContain("0");
    expect(mocks.daemon).toHaveBeenCalledWith("audit.config.get");
  });

  it("saves config, flushes queue, and clears config", async () => {
    mocks.daemon
      .mockResolvedValueOnce(
        JSON.stringify({ enabled: false, configured: false, queued_events: 0 }),
      )
      .mockResolvedValueOnce(
        JSON.stringify({
          enabled: true,
          configured: true,
          queued_events: 2,
          config: {
            endpoint_url: "https://audit.example.com",
            org_id: "org-1",
            actor_id: "alice",
            device_id: "dev-1",
            enabled: true,
            batch_size: 100,
            flush_interval_secs: 60,
          },
        }),
      )
      .mockResolvedValueOnce(
        JSON.stringify({
          status: "flushed",
          accepted: 2,
          duplicate: 0,
          rejected: 0,
          queued_events: 0,
        }),
      )
      .mockResolvedValueOnce(
        JSON.stringify({ enabled: false, configured: false, queued_events: 0 }),
      );

    const utils = render(
      <I18nProvider>
        <AuditSettingsSection />
      </I18nProvider>,
    );
    await waitFor(() => {
      expect(utils.getByTestId("audit-status-badge")).toBeTruthy();
    });

    fireEvent.click(utils.getByTestId("audit-enabled"));
    fireEvent.input(utils.getByTestId("audit-endpoint-url"), {
      target: { value: "https://audit.example.com" },
    });
    fireEvent.input(utils.getByTestId("audit-org-id"), { target: { value: "org-1" } });
    fireEvent.input(utils.getByTestId("audit-actor-id"), { target: { value: "alice" } });
    fireEvent.input(utils.getByTestId("audit-device-id"), { target: { value: "dev-1" } });
    // SolidJS 2.0 batches signal writes on the microtask queue.
    await Promise.resolve();
    fireEvent.click(utils.getByTestId("audit-save"));

    await waitFor(() => {
      expect(utils.getByTestId("audit-status-badge").textContent).toBe("Configured");
    });
    expect(mocks.daemon).toHaveBeenCalledWith("audit.config.set", {
      endpoint_url: "https://audit.example.com",
      org_id: "org-1",
      actor_id: "alice",
      device_id: "dev-1",
      enabled: true,
      batch_size: 100,
      flush_interval_secs: 60,
    });

    fireEvent.click(utils.getByTestId("audit-flush"));
    await waitFor(() => {
      expect(utils.getByTestId("audit-feedback").textContent).toContain("2 accepted");
    });
    expect(mocks.daemon).toHaveBeenCalledWith("audit.flush");

    fireEvent.click(utils.getByTestId("audit-clear"));
    await waitFor(() => {
      expect(utils.getByTestId("audit-status-badge").textContent).toBe("Not configured");
    });
    expect(mocks.daemon).toHaveBeenCalledWith("audit.config.set", "null");
  });

  it("shows validation error when required fields are empty", async () => {
    mocks.daemon.mockResolvedValueOnce(
      JSON.stringify({ enabled: false, configured: false, queued_events: 0 }),
    );
    const utils = render(
      <I18nProvider>
        <AuditSettingsSection />
      </I18nProvider>,
    );
    await waitFor(() => {
      expect(utils.getByTestId("audit-status-badge")).toBeTruthy();
    });

    fireEvent.click(utils.getByTestId("audit-save"));
    await waitFor(() => {
      expect(utils.getByTestId("audit-feedback").textContent).toContain("required");
    });
    expect(mocks.daemon).toHaveBeenCalledTimes(1);
  });
});
