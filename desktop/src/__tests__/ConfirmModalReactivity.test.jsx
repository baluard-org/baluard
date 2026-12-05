// ConfirmModal confirmDisabled + children reactivity regression.
//
// Guards three behaviors: the optional confirmDisabled gate must react to
// signal changes after the dialog is visible, children passed into the
// dialog must keep their reactive effects alive (a double read of
// props.children — e.g. as a Show condition — detaches the subtree's owner
// and freezes it at first paint), and a disabled confirm must never fire
// onConfirm.
import { describe, test, expect, vi } from "vitest";
import { render, fireEvent, cleanup } from "@solidjs/testing-library";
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
    expect(btn.disabled).toBe(false);
    cleanup();
  });

  test("a disabled confirm never fires onConfirm", async () => {
    const onConfirm = vi.fn();
    render(() => (
      <ConfirmModal show idPrefix="d" title="T" body="B" confirmLabel="go" confirmDisabled onConfirm={onConfirm} />
    ));
    fireEvent.click(document.querySelector('[data-testid="confirm-accept"]'));
    await Promise.resolve();
    expect(onConfirm).not.toHaveBeenCalled();
    cleanup();
  });
});
