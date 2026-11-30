import { describe, test, expect, vi, beforeEach, afterEach } from "vitest";
import { render, cleanup, fireEvent } from "@solidjs/testing-library";

import FocusTrap from "../components/FocusTrap.jsx";

// Focus location must not gate Escape: the window-level handler closes the
// modal even when autofocus failed, and nested traps close innermost-first.
describe("FocusTrap", () => {
  beforeEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  function mountSingle(onEscape) {
    let container;
    render(() => (
      <div ref={container}>
        <input data-testid="field" />
        <FocusTrap containerRef={container} onEscape={onEscape} />
      </div>
    ));
    return container;
  }

  test("Escape with focus outside the container still closes", async () => {
    const onEscape = vi.fn();
    mountSingle(onEscape);
    // Simulate autofocus failure: nothing inside the dialog holds focus.
    document.activeElement?.blur?.();
    expect(document.activeElement).toBe(document.body);
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(onEscape).toHaveBeenCalledTimes(1);
  });

  test("Escape with focus inside fires exactly once", async () => {
    const onEscape = vi.fn();
    const container = mountSingle(onEscape);
    const field = container.querySelector("[data-testid=field]");
    field.focus();
    // The event bubbles through the container (which stops it) so the
    // window-level handler of the same trap must not fire a second time.
    fireEvent.keyDown(field, { key: "Escape" });
    expect(onEscape).toHaveBeenCalledTimes(1);
  });

  test("window Escape closes only the top-most stacked trap", async () => {
    const outerEsc = vi.fn();
    const innerEsc = vi.fn();
    let outer;
    let inner;
    render(() => (
      <div ref={outer}>
        <FocusTrap containerRef={outer} onEscape={outerEsc} />
        <div ref={inner}>
          <FocusTrap containerRef={inner} onEscape={innerEsc} />
        </div>
      </div>
    ));
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(innerEsc).toHaveBeenCalledTimes(1);
    expect(outerEsc).not.toHaveBeenCalled();
    // Closing the inner trap pops the stack; the next Escape takes the outer.
    cleanup();
    render(() => (
      <div ref={outer}>
        <FocusTrap containerRef={outer} onEscape={outerEsc} />
      </div>
    ));
    fireEvent.keyDown(document.body, { key: "Escape" });
    expect(outerEsc).toHaveBeenCalledTimes(1);
  });

  test("Escape inside a nested dialog closes only that dialog", async () => {
    const outerEsc = vi.fn();
    const innerEsc = vi.fn();
    let outer;
    let inner;
    render(() => (
      <div ref={outer}>
        <input data-testid="outer-field" />
        <FocusTrap containerRef={outer} onEscape={outerEsc} />
        <div ref={inner}>
          <input data-testid="inner-field" />
          <FocusTrap containerRef={inner} onEscape={innerEsc} />
        </div>
      </div>
    ));
    const innerField = document.querySelector("[data-testid=inner-field]");
    innerField.focus();
    fireEvent.keyDown(innerField, { key: "Escape" });
    expect(innerEsc).toHaveBeenCalledTimes(1);
    expect(outerEsc).not.toHaveBeenCalled();
  });
});
