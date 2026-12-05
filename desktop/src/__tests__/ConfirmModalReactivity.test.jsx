// ConfirmModal confirmDisabled + children reactivity regression.
//
// Guards two behaviors at once: the optional confirmDisabled gate must
// react to signal changes after the dialog is visible, and children passed
// into the dialog must keep their reactive effects alive (a double read of
// props.children — e.g. as a Show condition — detaches the subtree's owner
// and freezes it at first paint).
import { describe, test, expect, vi } from "vitest";
import { render, fireEvent } from "@solidjs/testing-library";
import { createSignal, Show } from "solid-js";
import ConfirmModal from "../components/ConfirmModal.jsx";

vi.mock("../i18n/index.jsx", () => ({
  useI18n: () => ({ t: (k) => k }),
}));

describe("ConfirmModal confirmDisabled reactivity", () => {
  test("flips when the signal flips", async () => {
    const [ack, setAck] = createSignal(false);
    const [ackOn, setAckOn] = createSignal(false);
    setAckOn(true);
    render(() => (
      <ConfirmModal
        show
        idPrefix="t"
        title="T"
        body="B"
        confirmLabel="go"
        confirmDisabled={!ack()}
        onConfirm={() => {}}
      >
        <Show when={ackOn()}>
          <input type="checkbox" data-testid="probe-box" checked={ack()} onChange={(e) => setAck(e.currentTarget.checked)} />
        </Show>
      </ConfirmModal>
    ));
    const box = document.querySelector('[data-testid="probe-box"]');
    const btn = document.querySelector('[data-testid="confirm-accept"]');
    expect(btn.disabled).toBe(true);
    fireEvent.click(box);
    await Promise.resolve();
    await Promise.resolve();
    console.log("FINAL_BTN_DISABLED:", btn.disabled);
    expect(btn.disabled).toBe(false);
  });
});
