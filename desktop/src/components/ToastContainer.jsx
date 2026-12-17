import { For, onSettled, onCleanup } from "solid-js";
import { toasts, leaving, beginExit, dismiss, pauseToast, resumeToast, setToastExitAnimator } from "../context/toastSignal.js";
import { isTrapActive } from "./FocusTrap.jsx";
import { useI18n } from "../i18n/index.jsx";

const ICONS = {
  // Factories, not values: module-scope JSX compiles to a single shared DOM
  // node in Solid, so plain values moved the icon to the newest toast.
  success: () => (
    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
      <polyline points="20 6 9 17 4 12" />
    </svg>
  ),
  error: () => (
    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="10" />
      <line x1="15" y1="9" x2="9" y2="15" />
      <line x1="9" y1="9" x2="15" y2="15" />
    </svg>
  ),
  warning: () => (
    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  ),
  info: () => (
    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
      <circle cx="12" cy="12" r="10" />
      <line x1="12" y1="16" x2="12" y2="12" />
      <line x1="12" y1="8" x2="12.01" y2="8" />
    </svg>
  ),
};

export default function ToastContainer() {
  const { t } = useI18n();

  // Exit choreography: mark the toast leaving (its row plays toastOut),
  // collapse the wrapper height so the stack closes up smoothly, then
  // remove it once the animation window has passed.
  const EXIT_MS = 210;
  const cardEls = new Map();
  const exitTimers = new Map();

  function animateOut(id) {
    if (!beginExit(id)) return;
    const el = cardEls.get(id);
    if (el) {
      el.style.height = `${el.offsetHeight}px`;
      el.style.overflow = "hidden";
      void el.offsetHeight; // commit the start height before collapsing
      el.style.height = "0px";
    }
    exitTimers.set(
      id,
      setTimeout(() => {
        exitTimers.delete(id);
        cardEls.delete(id);
        dismiss(id);
      }, EXIT_MS),
    );
  }

  // Modal traps consume their Escape first (container listener + escStack);
  // this handler only fires for the bare workspace, so it must yield to a
  // consumed event or an open dialog before dismissing a toast.
  const onKeyDown = (e) => {
    if (e.key !== "Escape") return;
    if (e.defaultPrevented || e.isComposing || isTrapActive()) return;
    const newest = toasts()[toasts().length - 1];
    if (newest) animateOut(newest.id);
  };
  onSettled(() => {
    window.addEventListener("keydown", onKeyDown);
    setToastExitAnimator(animateOut);
  });
  onCleanup(() => {
    window.removeEventListener("keydown", onKeyDown);
    setToastExitAnimator(null);
    for (const id of exitTimers.keys()) clearTimeout(exitTimers.get(id));
  });

  return (
    // Always mounted: the aria-live region must exist before the first toast
    // for screen readers to announce it. Top-center matches UpdateBanner's
    // announcement band; the theme toggle owns top-right and the storage
    // gate owns bottom-center, so a pointer-transparent stack here collides
    // with nothing. Rows render oldest-first so each newer card paints over
    // the previous one (deck fan, styled in app.css).
    <div
      class="toast-container fixed top-4 left-1/2 -translate-x-1/2 z-[200] flex flex-col items-center pointer-events-none w-[min(560px,calc(100vw-2rem))]"
      aria-live="polite"
    >
      <For each={toasts()}>
        {(item) => (
          <div
            ref={(el) => cardEls.set(item.id, el)}
            class={{
              "toast-container__card": true,
              "toast-container__card--leaving": leaving().has(item.id),
            }}
          >
            <div
              class={`toast-container__toast pointer-events-auto toast-enter flex items-start gap-2.5 px-4 py-3 rounded-xl border shadow-lg toast-container__toast--${item.type}`}
              role={item.type === "error" ? "alert" : "status"}
              onMouseEnter={() => pauseToast(item.id)}
              onMouseLeave={() => resumeToast(item.id)}
              onFocusIn={() => pauseToast(item.id)}
              onFocusOut={() => resumeToast(item.id)}
            >
              <div class={`toast-container__toast-icon shrink-0 mt-0.5`}>
                {ICONS[item.type]()}
              </div>
              <p class="toast-container__toast-message text-xs font-medium leading-relaxed flex-1 min-w-0 break-words">
                {item.message}
              </p>
              <button
                type="button"
                aria-label={t("common.dismiss")}
                onClick={() => animateOut(item.id)}
                class="toast-container__toast-close shrink-0 p-0.5 rounded-md transition-opacity cursor-pointer"
              >
                <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round">
                  <line x1="18" y1="6" x2="6" y2="18" />
                  <line x1="6" y1="6" x2="18" y2="18" />
                </svg>
              </button>
            </div>
          </div>
        )}
      </For>
    </div>
  );
}
