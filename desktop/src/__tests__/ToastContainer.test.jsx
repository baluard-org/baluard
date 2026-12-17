// ToastContainer tests: icon-per-toast regression, universal close button,
// hover-paused auto-dismiss, Escape dismissal (yielding to modals and
// consumed events), and live-region/role semantics.
//
// Solid 2 defers dynamic JSX insertions to the microtask queue; asserts
// wait one macrotask (or an async timer tick under fake timers) so the
// rows are actually in the DOM.

import { describe, expect, it, beforeEach, afterEach, vi } from "vitest";
import { render, fireEvent, cleanup } from "@solidjs/testing-library";

const { trapState } = vi.hoisted(() => ({ trapState: { active: false } }));

vi.mock("../components/FocusTrap.jsx", () => ({
  default: () => null,
  isTrapActive: () => trapState.active,
}));

import ToastContainer from "../components/ToastContainer.jsx";
import { I18nProvider } from "../i18n/index.jsx";
import { toast, dismiss, toasts } from "../context/toastSignal.js";

async function flushInsertions() {
  await new Promise((r) => setTimeout(r, 0));
}

async function flushFake() {
  await vi.advanceTimersByTimeAsync(0);
}

function renderToasts() {
  return render(() => (
    <I18nProvider>
      <ToastContainer />
    </I18nProvider>
  ));
}

describe("ToastContainer", () => {
  beforeEach(() => {
    trapState.active = false;
    for (const t of toasts()) dismiss(t.id);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it("renders one icon per toast when several are live", async () => {
    const { container } = renderToasts();
    toast("success", "first");
    toast("success", "second");
    toast("error", "third");
    await flushInsertions();

    const rows = container.querySelectorAll(".toast-container__toast");
    const icons = container.querySelectorAll(".toast-container__toast-icon svg");
    expect(rows.length).toBe(3);
    expect(icons.length).toBe(3);
  });

  it("always keeps the live region mounted, even with zero toasts", () => {
    const { container } = renderToasts();
    const live = container.querySelector('[aria-live="polite"]');
    expect(live).not.toBeNull();
    expect(live.classList.contains("toast-container")).toBe(true);
  });

  it("renders a close button on every toast type and dismisses on click", async () => {
    vi.useFakeTimers();
    const { container } = renderToasts();
    toast("success", "ok");
    toast("error", "bad");
    toast("warning", "careful");
    toast("info", "fyi");
    await flushFake();

    const buttons = container.querySelectorAll(".toast-container__toast-close");
    expect(buttons.length).toBe(4);
    expect(buttons[0].getAttribute("aria-label")).toBe("Dismiss");
    expect(buttons[0].getAttribute("type")).toBe("button");

    // Close plays an exit animation first: the card stays in the DOM
    // flagged as leaving, then is removed.
    fireEvent.click(buttons[0]);
    await flushFake();
    const cards = container.querySelectorAll(".toast-container__card");
    expect(cards[0].classList.contains("toast-container__card--leaving")).toBe(true);
    expect(container.querySelectorAll(".toast-container__toast").length).toBe(4);
    await vi.advanceTimersByTimeAsync(220);
    expect(container.querySelectorAll(".toast-container__toast").length).toBe(3);
  });

  it("caps the deck at four cards, dropping the oldest", async () => {
    vi.useFakeTimers();
    const { container } = renderToasts();
    for (const n of [1, 2, 3, 4, 5, 6]) toast("info", `card ${n}`);
    await flushFake();

    // Evicted cards exit through the same animation, so six rows exist
    // until the exit window passes; the cap counts live cards only.
    expect(container.querySelectorAll(".toast-container__toast").length).toBe(6);
    await vi.advanceTimersByTimeAsync(220);
    const rows = container.querySelectorAll(".toast-container__toast");
    expect(rows.length).toBe(4);
    expect(rows[0].textContent).toContain("card 3");
    expect(rows[3].textContent).toContain("card 6");
  });

  it("uses role=alert for errors and role=status for the rest", async () => {
    const { container } = renderToasts();
    toast("success", "ok");
    toast("error", "bad");
    await flushInsertions();

    const rows = container.querySelectorAll(".toast-container__toast");
    expect(rows[0].getAttribute("role")).toBe("status");
    expect(rows[1].getAttribute("role")).toBe("alert");
  });

  it("pauses the auto-dismiss on hover and resumes with a 1s floor", async () => {
    vi.useFakeTimers();
    const { container } = renderToasts();
    toast("success", "ok");
    await flushFake();

    const row = container.querySelector(".toast-container__toast");
    await vi.advanceTimersByTimeAsync(3500);
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();

    fireEvent.mouseEnter(row);
    await vi.advanceTimersByTimeAsync(2000);
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();

    fireEvent.mouseLeave(row);
    await vi.advanceTimersByTimeAsync(500);
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();
    // Timer expiry starts the exit animation, then the card is removed.
    await vi.advanceTimersByTimeAsync(600);
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();
    expect(container.querySelector(".toast-container__card--leaving")).not.toBeNull();
    await vi.advanceTimersByTimeAsync(220);
    expect(container.querySelector(".toast-container__toast")).toBeNull();
  });

  it("Escape dismisses the newest toast only", async () => {
    vi.useFakeTimers();
    const { container } = renderToasts();
    toast("success", "older");
    toast("info", "newest");
    await flushFake();

    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", cancelable: true }));
    await flushFake();

    // Newest card exits through the animation window first.
    const leaving = container.querySelectorAll(".toast-container__card--leaving");
    expect(leaving.length).toBe(1);
    expect(leaving[0].textContent).toContain("newest");
    await vi.advanceTimersByTimeAsync(220);

    const rows = container.querySelectorAll(".toast-container__toast");
    expect(rows.length).toBe(1);
    expect(rows[0].textContent).toContain("older");
  });

  it("Escape ignores consumed events and open modals", async () => {
    vi.useFakeTimers();
    const { container } = renderToasts();
    toast("success", "stay");
    await flushFake();

    trapState.active = true;
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", cancelable: true }));
    await flushFake();
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();

    trapState.active = false;
    const consumed = new KeyboardEvent("keydown", { key: "Escape", cancelable: true });
    consumed.preventDefault();
    window.dispatchEvent(consumed);
    await flushFake();
    expect(container.querySelector(".toast-container__toast")).not.toBeNull();

    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", cancelable: true }));
    await vi.advanceTimersByTimeAsync(220);
    expect(container.querySelector(".toast-container__toast")).toBeNull();
  });
});
