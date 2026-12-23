import { onSettled } from "solid-js";

// Escape is handled at window level so it works no matter where focus sits
// (the container-level listener only sees keys typed inside the dialog).
// Multiple traps can be mounted at once (settings modal with nested
// backup/health dialogs), so each trap joins a stack and only the top-most
// one consumes window-level Escape; when focus is inside a dialog its
// container listener still handles Escape first and stops propagation.
const escStack = [];

/** True while any FocusTrap is open; Escape consumers below the modal layer must yield. */
export function isTrapActive() {
  return escStack.length > 0;
}

/** True when the given container owns the top-most active FocusTrap. */
export function isTopTrapContainer(el) {
  if (!el || escStack.length === 0) return false;
  return escStack[escStack.length - 1].container === el;
}

/** True when no blocking modal sits above the palette or settings layer. */
export function canTogglePaletteFromTopTrap(ownContainer = null) {
  if (escStack.length === 0) return true;
  const top = escStack[escStack.length - 1];
  if (ownContainer && top.container === ownContainer) return true;
  return top.allowPalette === true;
}

/**
 * Trap keyboard focus inside a modal dialog.
 *
 * Usage (inside a <Show when={open}>):
 *   <div ref={containerRef} ...>
 *     <FocusTrap />
 *     ...modal content...
 *   </div>
 *
 * Provides:
 * - Tab/Shift+Tab trapped within the container
 * - Escape closes via props.onEscape (required), focus location irrelevant
 * - Auto-focuses the first focusable element on mount
 */
export default function FocusTrap(props) {
  let previouslyFocused = null;

  function getFocusable(container) {
    if (!container) return [];
    return Array.from(
      container.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
      )
    ).filter((el) => !el.disabled && el.offsetParent !== null);
  }

  function handleKeyDown(e) {
    // A sibling-mounted inner trap (not a DOM descendant) still owns the
    // stack top; this container must not consume its Escape first.
    const top = escStack[escStack.length - 1];
    if (e.key === "Escape" && top?.id !== trapId) return;
    if (e.key === "Escape") {
      if (e.isComposing) return;
      e.stopPropagation();
      props.onEscape?.();
      return;
    }

    if (e.key === "Tab") {
      // Callers pass either an element ref or a getter (an id lookup
      // that only exists after render).
      const container =
        typeof props.containerRef === "function" ? props.containerRef() : props.containerRef;
      if (!container) return;

      const focusable = getFocusable(container);
      if (!focusable.length) return;

      const first = focusable[0];
      const last = focusable[focusable.length - 1];

      if (e.shiftKey) {
        if (document.activeElement === first) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    }
  }

  function handleWindowKeyDown(e) {
    // Container events stop propagating, so reaching the window means focus
    // was outside every dialog; only the top-most trap may consume Esc.
    // An Escape another handler already consumed, or one closing an IME
    // composition, must not close the dialog underneath it.
    if (e.defaultPrevented || e.isComposing) return;
    if (e.key === "Escape" && escStack[escStack.length - 1]?.id === trapId) {
      props.onEscape?.();
    }
  }

  const trapId = Symbol();

  onSettled(() => {
    previouslyFocused = document.activeElement;
    // Callers pass either an element ref or a getter (an id lookup
    // that only exists after render).
    const container =
      typeof props.containerRef === "function" ? props.containerRef() : props.containerRef;
    escStack.push({ id: trapId, container: container || null, allowPalette: props.allowPalette === true });

    if (container) {
      container.addEventListener("keydown", handleKeyDown);
    }
    window.addEventListener("keydown", handleWindowKeyDown);

    // Auto-focus first focusable element
    if (container) {
      const focusable = getFocusable(container);
      if (focusable.length) {
        // If there's a primary action (last button in the button group), focus that
        // Otherwise focus the first focusable element
        focusable[0].focus();
      }
    }

    return () => {
      if (container) {
        container.removeEventListener("keydown", handleKeyDown);
      }
      window.removeEventListener("keydown", handleWindowKeyDown);
      const at = escStack.findIndex((entry) => entry.id === trapId);
      if (at !== -1) escStack.splice(at, 1);
      // Restore focus to whatever had it before the modal opened
      if (previouslyFocused && typeof previouslyFocused.focus === "function") {
        previouslyFocused.focus();
      }
    };
  });

  return null;
}
