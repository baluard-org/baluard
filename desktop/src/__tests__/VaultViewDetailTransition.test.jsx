import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, fireEvent, screen, waitFor } from "@solidjs/testing-library";

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k) => k, locale: () => "en", setLocale: vi.fn() }),
  I18nProvider: (p) => p.children,
}));

const daemonMock = vi.fn();
vi.mock("../lib/daemon.js", () => ({ daemon: (...a) => daemonMock(...a) }));

vi.mock("../context/toastSignal.js", () => ({
  toast: vi.fn(),
  toastError: vi.fn(),
  toastSuccess: vi.fn(),
  toastWarning: vi.fn(),
  toasts: [],
}));

vi.mock("../context/VaultSwitcherContext.jsx", () => ({
  useVaultSwitcher: () => ({
    activeSlug: () => "vault-a",
    unlockRequest: vi.fn(),
    vaults: () => [],
    refresh: vi.fn().mockResolvedValue(undefined),
    switchTo: vi.fn().mockResolvedValue(undefined),
  }),
}));

vi.mock("../context/AuthContext.jsx", () => ({
  useAuth: () => ({ lock: vi.fn(), signOut: vi.fn() }),
  AuthContext: { Provider: (p) => p.children },
}));

vi.mock("@tauri-apps/api/event", () => ({
  listen: vi.fn().mockResolvedValue(() => {}),
}));

vi.mock("../components/CipherRow.jsx", () => ({
  default: (props) => (
    <div
      data-testid="row"
      data-name={props.cipher.name}
      data-active={props.active ? "true" : "false"}
      onClick={() => props.onSelect(props.cipher)}
    />
  ),
}));
vi.mock("../components/CipherDetail.jsx", () => ({
  default: (props) => (
    <div data-testid="detail" data-id={props.cipher.id} class="h-full">
      <button data-testid="detail-close" onClick={props.onClose}>close</button>
    </div>
  ),
}));
vi.mock("../components/AskAccessModal.jsx", () => ({ default: () => null }));
vi.mock("../components/VaultSwitcher.jsx", () => ({ default: (p) => p.children || null }));
vi.mock("../components/OpenSharedModal.jsx", () => ({ default: () => null }));
vi.mock("../components/ConflictBanner.jsx", () => ({ default: () => null }));
vi.mock("../components/LegacyBanner.jsx", () => ({ default: () => null }));
vi.mock("../components/RemovalBanner.jsx", () => ({ default: () => null }));

import VaultView from "../components/VaultView.jsx";
import { VaultProvider } from "../context/VaultContext.jsx";

const FIXTURES = [
  { id: "a", type: "secureNote", name: "04", notes: "n4" },
  { id: "b", type: "secureNote", name: "05", notes: "n5" },
  { id: "c", type: "secureNote", name: "06", notes: "n6" },
];

const row = (name) => screen.getAllByTestId("row").find((r) => r.getAttribute("data-name") === name);
const nextTwoFrames = () => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
const waitMs = (ms) => new Promise((r) => setTimeout(r, ms));

describe("VaultView detail pane transitions", () => {
  beforeEach(() => {
    daemonMock.mockReset();
    daemonMock.mockImplementation(async (action, payload) => {
      if (action === "vault.list_ids") {
        return JSON.stringify({
          ids: FIXTURES.map((f) => f.id),
          folders: [],
          tags: [],
          trash: [],
          archived: [],
          unreadable: 0,
          total: FIXTURES.length,
        });
      }
      if (action === "vault.list_full_batch") {
        const { ids: want } = JSON.parse(payload);
        return JSON.stringify({ ciphers: FIXTURES.filter((f) => want.includes(f.id)) });
      }
      return "{}";
    });
  });

  it("switches 04 -> 05 -> 06 -> close -> 04 via Transition without motion-slide-enter", async () => {
    render(() => (
      <VaultProvider>
        <VaultView />
      </VaultProvider>
    ));

    await waitFor(() => expect(row("04")).toBeTruthy());

    // welcome -> 04
    const welcome = screen.getByText("entry.selectPrompt").parentElement;
    fireEvent.click(row("04"));
    await Promise.resolve();
    expect(welcome.classList.contains("slide-exit-active")).toBe(true);
    await nextTwoFrames();
    fireEvent(welcome, new Event("transitionend"));
    await Promise.resolve();
    const el04 = screen.getByTestId("detail");
    expect(el04.dataset.id).toBe("a");
    expect(el04.classList.contains("motion-slide-enter")).toBe(false);
    expect(el04.classList.contains("slide-enter-active")).toBe(true);
    await nextTwoFrames();
    fireEvent(el04, new Event("transitionend"));
    await Promise.resolve();

    // 04 -> 05
    fireEvent.click(row("05"));
    await Promise.resolve();
    expect(el04.dataset.id).toBe("a");
    expect(el04.classList.contains("slide-exit-active")).toBe(true);
    await nextTwoFrames();
    fireEvent(el04, new Event("transitionend"));
    await Promise.resolve();
    const el05 = screen.getByTestId("detail");
    expect(el05.dataset.id).toBe("b");
    expect(el05.classList.contains("motion-slide-enter")).toBe(false);
    expect(el05.parentElement.classList.contains("motion-slide-enter")).toBe(false);
    expect(el05.classList.contains("slide-enter-active")).toBe(true);
    await nextTwoFrames();
    fireEvent(el05, new Event("transitionend"));
    await Promise.resolve();

    // 05 -> 06
    fireEvent.click(row("06"));
    await Promise.resolve();
    expect(row("06").getAttribute("data-active")).toBe("true");
    expect(el05.classList.contains("slide-exit-active")).toBe(true);
    await nextTwoFrames();
    fireEvent(el05, new Event("transitionend"));
    await Promise.resolve();
    const el06 = screen.getByTestId("detail");
    expect(el06.dataset.id).toBe("c");
    expect(el06.classList.contains("motion-slide-enter")).toBe(false);
    await nextTwoFrames();
    fireEvent(el06, new Event("transitionend"));
    await Promise.resolve();

    // 06 -> close -> 04
    fireEvent.click(screen.getByTestId("detail-close"));
    await Promise.resolve();
    await nextTwoFrames();
    fireEvent(el06, new Event("transitionend"));
    await Promise.resolve();
    expect(screen.getByText("entry.selectPrompt")).toBeTruthy();

    fireEvent.click(row("04"));
    await Promise.resolve();
    const welcomeAgain = screen.getByText("entry.selectPrompt").parentElement;
    await nextTwoFrames();
    fireEvent(welcomeAgain, new Event("transitionend"));
    await Promise.resolve();
    expect(screen.getByTestId("detail").dataset.id).toBe("a");
  });

  it("recovers and finishes switching even when transitionend never fires", async () => {
    render(() => (
      <VaultProvider>
        <VaultView />
      </VaultProvider>
    ));

    await waitFor(() => expect(row("04")).toBeTruthy());

    fireEvent.click(row("04"));
    await waitFor(() => expect(screen.getByTestId("detail").dataset.id).toBe("a"), { timeout: 600 });

    fireEvent.click(row("05"));
    await waitFor(() => expect(screen.getByTestId("detail").dataset.id).toBe("b"), { timeout: 600 });

    // Trigger exit on 05 without dispatching transitionend at all.
    fireEvent.click(row("06"));
    await waitMs(300);
    expect(screen.getByTestId("detail").dataset.id).toBe("c");
  });
});
