// Local Transition component, vendored from solid-transition-group (MIT,
// https://github.com/solidjs-community/solid-transition-group @ v0.3.0) and
// trimmed to the surface Baluard uses (`name`, `mode`). The upstream package
// is unmaintained (last release 2025-01) and incompatible with Solid 2.0;
// the machinery now lives in @solid-primitives/transition-group v2, which
// peers solid-js ^2.0.0-rc.
//
// Class convention (matches the existing app.css rules):
//   {name}-enter, {name}-enter-active, {name}-enter-to,
//   {name}-exit, {name}-exit-active, {name}-exit-to
import { createMemo } from "solid-js";
import { createSwitchTransition } from "@solid-primitives/transition-group";
import { resolveFirst } from "@solid-primitives/refs";

function nextFrame(fn) {
  // Two frames so the CSS transition triggers reliably on Firefox.
  requestAnimationFrame(() => requestAnimationFrame(fn));
}

function parseMaxTimeMs(value) {
  if (!value) return 0;
  let max = 0;
  for (const part of value.split(",")) {
    const raw = part.trim();
    const ms = raw.endsWith("ms") ? parseFloat(raw) : raw.endsWith("s") ? parseFloat(raw) * 1000 : 0;
    if (Number.isFinite(ms) && ms > max) max = ms;
  }
  return max;
}

function maxMotionMs(el) {
  const style = getComputedStyle(el);
  return Math.max(
    parseMaxTimeMs(style.transitionDuration) + parseMaxTimeMs(style.transitionDelay),
    parseMaxTimeMs(style.animationDuration) + parseMaxTimeMs(style.animationDelay),
  );
}

function runTransition(el, startClasses, activeClasses, endClasses, done) {
  let finished = false;
  let timer;
  function endTransition(e) {
    if (finished || (e && e.target !== el)) return;
    finished = true;
    clearTimeout(timer);
    el.removeEventListener("transitionend", endTransition);
    el.removeEventListener("animationend", endTransition);
    el.classList.remove(...startClasses, ...activeClasses, ...endClasses);
    done?.();
  }
  el.classList.add(...startClasses, ...activeClasses);
  // Guarantee completion if transitionend/animationend never fires (e.g., overridden by CSS fill or throttled rAF).
  timer = setTimeout(endTransition, maxMotionMs(el) + 150);
  nextFrame(() => {
    if (finished) return;
    if (!el.isConnected) return endTransition();
    el.classList.remove(...startClasses);
    el.classList.add(...endClasses);
    el.addEventListener("transitionend", endTransition);
    el.addEventListener("animationend", endTransition);
  });
}

function enterTransition(classes, el, done) {
  runTransition(el, classes.enter, classes.enterActive, classes.enterTo, done);
}

function exitTransition(classes, el, done) {
  if (!el.parentNode) return done?.();
  runTransition(el, classes.exit, classes.exitActive, classes.exitTo, done);
}

/**
 * Applies enter/leave animations to the single element rendered by
 * `props.children` (typically a `<Show>`/`<Switch>` branch).
 */
export function Transition(props) {
  const classnames = createMemo(() => {
    const name = props.name || "s";
    return {
      enterActive: [`${name}-enter-active`],
      enter: [`${name}-enter`],
      enterTo: [`${name}-enter-to`],
      exitActive: [`${name}-exit-active`],
      exit: [`${name}-exit`],
      exitTo: [`${name}-exit-to`],
    };
  });
  return createSwitchTransition(resolveFirst(() => props.children), {
    mode: props.mode,
    appear: props.appear,
    onEnter(el, done) {
      enterTransition(classnames(), el, done);
    },
    onExit(el, done) {
      exitTransition(classnames(), el, done);
    },
  });
}
