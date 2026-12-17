import { createSignal } from "solid-js";

let nextId = 0;

// ── Toast signal ──
// Solid 2 applies signal writes on the scheduler tick, so a read right
// after a write is stale. The plain list is the synchronous source of
// truth for cap/dismiss math; the signal mirrors it for rendering.
let toastList = [];
const [toasts, setToasts] = createSignal([]);

function commit() {
  setToasts(toastList.slice());
}

// Auto-dismiss timers are pausable: hover/focus on a toast suspends its
// countdown so it cannot vanish mid-read. Resuming keeps at least
// RESUME_FLOOR_MS so a toast does not disappear the instant the pointer
// leaves.
const timers = new Map(); // id -> { timerId, remaining, startedAt }
const RESUME_FLOOR_MS = 1000;

// The hub renders toasts as a vertical stack (newest in front, bottom);
// deeper than four cards the stack stops reading, so the oldest is dropped.
const MAX_TOASTS = 4;

// Exit phase: ids mid close-animation stay in toastList (so rows stay put)
// until the container finishes animating and calls dismiss(). beginExit()
// returns false for ids already leaving, so double-clicks and Escape races
// collapse into one exit. The cap counts non-leaving cards only, so a burst
// of new toasts evicts live cards, not already-dying ones.
const [leaving, setLeaving] = createSignal(new Set());

let exitAnimator = null;
/** Register the container's animate-out; timer expiry and cap eviction go
 *  through it so every close path plays the same exit. */
export function setToastExitAnimator(fn) {
  exitAnimator = fn;
}

function beginExit(id) {
  const t = toastList.find((x) => x.id === id);
  if (!t || leaving().has(id)) return false;
  const next = new Set(leaving());
  next.add(id);
  setLeaving(next);
  return true;
}

function exitOrDismiss(id) {
  if (exitAnimator) exitAnimator(id);
  else dismiss(id);
}

const DEFAULTS = {
  success: 4000,
  error: 8000,
  warning: 5000,
  info: 8000,
};

/**
 * Push a toast notification.
 * @param {"success"|"error"|"warning"|"info"} type
 * @param {string} message
 * @param {object} [opts]
 * @param {number} [opts.duration]  Auto-dismiss ms override (0 = manual only)
 */
export function toast(type, message, opts = {}) {
  const id = ++nextId;
  toastList = [...toastList, { id, type, message }];
  commit();

  const duration = opts.duration ?? DEFAULTS[type] ?? 4000;
  if (duration > 0) armTimer(id, duration);

  if (toastList.filter((t) => !leaving().has(t.id)).length > MAX_TOASTS) {
    const excess = toastList.length - MAX_TOASTS;
    for (const old of toastList.slice(0, excess)) {
      if (!leaving().has(old.id)) exitOrDismiss(old.id);
    }
  }

  return id;
}

function armTimer(id, duration) {
  const timerId = setTimeout(() => exitOrDismiss(id), duration);
  timers.set(id, { timerId, remaining: duration, startedAt: Date.now() });
}

/** Suspend a toast's auto-dismiss countdown (hover/focus). */
export function pauseToast(id) {
  const t = timers.get(id);
  if (!t || t.timerId === null) return;
  clearTimeout(t.timerId);
  const elapsed = Date.now() - t.startedAt;
  timers.set(id, { timerId: null, remaining: Math.max(t.remaining - elapsed, RESUME_FLOOR_MS), startedAt: 0 });
}

/** Resume a toast's auto-dismiss countdown after a pause. */
export function resumeToast(id) {
  const t = timers.get(id);
  if (!t || t.timerId !== null) return;
  const timerId = setTimeout(() => exitOrDismiss(id), t.remaining);
  timers.set(id, { ...t, timerId, startedAt: Date.now() });
}

/** Dismiss a specific toast by id. */
export function dismiss(id) {
  const t = timers.get(id);
  if (t) {
    if (t.timerId !== null) clearTimeout(t.timerId);
    timers.delete(id);
  }
  if (leaving().has(id)) {
    const next = new Set(leaving());
    next.delete(id);
    setLeaving(next);
  }
  toastList = toastList.filter((x) => x.id !== id);
  commit();
}

/** Convenience shortcuts */
export const toastSuccess = (msg, opts) => toast("success", msg, opts);
export const toastError   = (msg, opts) => toast("error",   msg, opts);
export const toastWarning = (msg, opts) => toast("warning", msg, opts);
export const toastInfo    = (msg, opts) => toast("info",    msg, opts);

export { toasts, leaving, beginExit };
