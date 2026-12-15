// Shared field detection + fill heuristics.
//
// Used by BOTH content scripts:
//   content.js — popup-driven fill executor (injected on demand, Decision 9)
//   inline.js  — in-field dropdown (opt-out setting; amends Decision 9)
//
// Bundled into each content script as an IIFE by the vite closeBundle plugin
// (content scripts are classic scripts: no ES imports at runtime).

// Fill the best-detected login form with one credential. Fills the first
// visible password field + the best username field before it (same form).
// When cred.totpCode is set, also fills the first detected TOTP field.
export function fillLoginForm(cred, options = {}) {
  const password = cred.password || "";
  const username = cred.username || "";
  const totpCode = cred.totpCode || "";
  const customFields = cred.customFields || cred.custom_fields || [];
  const filledSet = new Set();
  const result = {
    filledUser: false,
    filledPassword: false,
    filledTotp: false,
    filledCustom: 0,
    lastFilledField: null,
  };

  // B10: TOTP-detected fields are NEVER password or username candidates,
  // even when styled type=password (Bitwarden's Citrix bug, inverse form:
  // the login password must not land in a masked OTP box).
  const passwords = visibleInputs("password").filter((i) => !isTotpField(i));
  if (passwords.length === 0) {
    // No password field on the page. Some flows (e.g. username-only step)
    // still want the username filled.
    const userOnly = visibleInputs("text")
      .concat(visibleInputs("email"))
      .filter((i) => !isTotpField(i));
    const userTarget = userOnly.find(isUsernameField) || userOnly[0];
    if (username && userTarget) {
      setNativeValue(userTarget, username);
      filledSet.add(userTarget);
      result.filledUser = true;
      if (isUsernameField(userTarget)) {
        result.lastFilledField = userTarget;
      }
    }
    if (totpCode && fillTotpField(totpCode, filledSet)) {
      result.filledTotp = true;
      result.lastFilledField =
        findTotpFields()[0] || findSegmentedTotpGroups()[0]?.[0] || result.lastFilledField;
    }
    if (customFields.length > 0) {
      result.filledCustom = fillCustomFields(customFields, { exclude: filledSet });
    }
    if (options.autoSubmit && result.lastFilledField && (result.filledTotp || isUsernameField(result.lastFilledField))) {
      submitLoginForm(result.lastFilledField);
    }
    return result;
  }

  const pwField = passwords[0];
  setNativeValue(pwField, password);
  filledSet.add(pwField);
  result.filledPassword = true;
  result.lastFilledField = pwField;

  // Find the username field: the last visible text-like input BEFORE the
  // password field in DOM order, within the same form.
  // Considering inputs AFTER the password (search boxes, captcha, OTP)
  // would misroute the username into the wrong field.
  const form = pwField.form;
  let userField = null;
  if (form) {
    // Call Element.prototype.querySelectorAll directly so an <input name="querySelectorAll">
    // inside the form cannot shadow or clobber form.querySelectorAll (DOM clobbering, H10).
    const allInputs = Array.from(Element.prototype.querySelectorAll.call(form, "input"));
    const pwIndex = allInputs.indexOf(pwField);
    const candidates = allInputs
      .slice(0, pwIndex)
      .filter((i) => isTextLike(i) && isVisible(i) && !isTotpField(i));
    userField = candidates[candidates.length - 1] || null;
  }
  // Fallback: any visible text-like input preceding the password.
  if (!userField) {
    const all = visibleInputs("text").concat(visibleInputs("email"));
    userField =
      all.find(
        (i) =>
          !isTotpField(i) &&
          Node.prototype.compareDocumentPosition.call(pwField, i) & Node.DOCUMENT_POSITION_PRECEDING
      ) || null;
  }
  if (username && userField) {
    setNativeValue(userField, username);
    filledSet.add(userField);
    result.filledUser = true;
  }

  if (totpCode && fillTotpField(totpCode, filledSet)) {
    result.filledTotp = true;
    result.lastFilledField =
      findTotpFields()[0] || findSegmentedTotpGroups()[0]?.[0] || result.lastFilledField;
  }

  if (customFields.length > 0) {
    result.filledCustom = fillCustomFields(customFields, { exclude: filledSet });
  }

  if (options.autoSubmit && result.lastFilledField) {
    submitLoginForm(result.lastFilledField);
  }
  return result;
}

const SUBMIT_LABEL_RE = /^(sign\s*in|log\s*in|submit|next|continue|verify)$/i;
const NON_SUBMIT_RE =
  /\b(show|hide|reveal|toggle|visibility|eye|google|apple|github|microsoft|facebook|sso|oauth|forgot|reset|cancel|back|close)\b/i;

function isLikelyNonSubmit(btn) {
  const text = [
    btn.getAttribute("aria-label"),
    btn.getAttribute("title"),
    btn.textContent,
    btn.value,
    btn.className,
  ]
    .filter(Boolean)
    .join(" ");
  return NON_SUBMIT_RE.test(text);
}

function findSubmitButton(form, anchor) {
  const scope = form || anchor.closest?.("div, section, main") || document;
  const qsa =
    scope === document
      ? Document.prototype.querySelectorAll.bind(document)
      : Element.prototype.querySelectorAll.bind(scope);
  const explicit = Array.from(qsa('button[type="submit"], input[type="submit"]')).filter(
    (b) => isVisible(b) && !isLikelyNonSubmit(b)
  );
  if (explicit.length > 0) return explicit[0];
  const typeless = Array.from(qsa("button:not([type])")).filter(
    (b) => isVisible(b) && !isLikelyNonSubmit(b)
  );
  if (typeless.length > 0) return typeless[0];
  const buttons = Array.from(qsa("button, input[type='button']")).filter(
    (b) => isVisible(b) && !isLikelyNonSubmit(b)
  );
  return buttons.find((b) => SUBMIT_LABEL_RE.test((b.textContent || b.value || "").trim())) || null;
}

function invokeRequestSubmit(form) {
  if (typeof form.requestSubmit === "function") {
    form.requestSubmit();
  } else if (
    typeof HTMLFormElement !== "undefined" &&
    typeof HTMLFormElement.prototype.requestSubmit === "function"
  ) {
    HTMLFormElement.prototype.requestSubmit.call(form);
  } else {
    EventTarget.prototype.dispatchEvent.call(
      form,
      new Event("submit", { bubbles: true, cancelable: true })
    );
  }
}

// Submit the login form safely without calling bare form.submit() (which
// bypasses SPA submit handlers and HTML5 validation).
export function submitLoginForm(anchor) {
  if (!anchor) return false;
  const form = anchor.form || anchor.closest?.("form") || null;
  if (form) {
    const rawAction = form.getAttribute("action");
    if (rawAction && rawAction.trim()) {
      try {
        if (new URL(rawAction, location.href).origin !== location.origin) return false;
      } catch {
        return false;
      }
    }
  }
  const btn = findSubmitButton(form, anchor);
  if (btn) {
    const isDisabled = () => btn.disabled || btn.getAttribute("aria-disabled") === "true";
    if (!isDisabled()) {
      btn.click();
      return true;
    }
    const startOrigin = location.origin;
    // Wake client-side validation (e.g. React/Angular) then retry once.
    anchor.dispatchEvent(
      new KeyboardEvent("keyup", { bubbles: true, cancelable: true, composed: true, key: "a" })
    );
    setTimeout(() => {
      if (location.origin !== startOrigin || !anchor.isConnected) return;
      if (!isDisabled()) {
        btn.click();
      } else if (form) {
        invokeRequestSubmit(form);
      }
    }, 250);
    return true;
  }
  if (form) {
    invokeRequestSubmit(form);
    return true;
  }
  anchor.dispatchEvent(
    new KeyboardEvent("keydown", {
      bubbles: true,
      cancelable: true,
      composed: true,
      key: "Enter",
      code: "Enter",
      keyCode: 13,
    })
  );
  anchor.dispatchEvent(
    new KeyboardEvent("keyup", {
      bubbles: true,
      cancelable: true,
      composed: true,
      key: "Enter",
      code: "Enter",
      keyCode: 13,
    })
  );
  return true;
}

// Collect elements matching `selector` across `root` and any open Shadow DOMs.
export function queryAllSelector(selector, root = document) {
  const results = [];
  const qsa = (node, sel) => {
    if (node.nodeType === 9) return Document.prototype.querySelectorAll.call(node, sel);
    if (node.nodeType === 11) return DocumentFragment.prototype.querySelectorAll.call(node, sel);
    return Element.prototype.querySelectorAll.call(node, sel);
  };
  const walk = (node) => {
    if (!node || typeof node.querySelectorAll !== "function") return;
    for (const el of qsa(node, selector)) results.push(el);
    for (const el of qsa(node, "*")) {
      if (el.shadowRoot) walk(el.shadowRoot);
    }
  };
  walk(root);
  return results;
}

export function deepActiveElement(root = document) {
  let active = root.activeElement;
  while (active && active.shadowRoot && active.shadowRoot.activeElement) {
    active = active.shadowRoot.activeElement;
  }
  return active || null;
}

export function visibleInputs(type) {
  return queryAllSelector(`input[type="${type}"]`).filter(isVisible);
}

// Fill the first detected TOTP field (or segmented OTP group) with a code.
// Returns whether a target was found.
export function fillTotpField(totpCode, filledSet = null) {
  const field = findTotpFields()[0];
  if (field) {
    setNativeValue(field, totpCode);
    if (filledSet) filledSet.add(field);
    return true;
  }
  const group = findSegmentedTotpGroups()[0];
  if (group && group.length > 0) {
    fillSegmentedTotpGroup(group, totpCode);
    if (filledSet) {
      for (const el of group) filledSet.add(el);
    }
    return true;
  }
  return false;
}

const SKIP_INPUT_TYPES = new Set(["hidden", "submit", "button", "reset", "image", "file"]);

export function getFieldLabelText(el) {
  if (!el) return "";
  const root = el.getRootNode?.() || document;
  const parts = [];
  if (el.id && typeof root.querySelectorAll === "function") {
    const escapedId = typeof CSS !== "undefined" && CSS.escape ? CSS.escape(el.id) : el.id;
    try {
      for (const lbl of root.querySelectorAll(`label[for="${escapedId}"]`)) {
        if (lbl.textContent) parts.push(lbl.textContent.trim());
      }
    } catch {
      // Ignore invalid selector edge cases.
    }
  }
  const wrapping = el.closest?.("label");
  if (wrapping && wrapping.textContent) parts.push(wrapping.textContent.trim());
  const labelledBy = el.getAttribute?.("aria-labelledby");
  if (labelledBy && typeof root.getElementById === "function") {
    for (const refId of labelledBy.trim().split(/\s+/)) {
      const ref = root.getElementById(refId);
      if (ref && ref.textContent) parts.push(ref.textContent.trim());
    }
  }
  return parts.join(" ").trim();
}

export function setSelectValue(el, value) {
  const target = String(value ?? "").trim().toLowerCase();
  if (!target) return false;
  const options = Array.from(el.options || []);
  const match =
    options.find((o) => (o.value || "").trim().toLowerCase() === target) ||
    options.find((o) => (o.textContent || "").trim().toLowerCase() === target);
  if (!match) return false;
  el.value = match.value;
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  flashFilledField(el);
  return true;
}

export function setCheckableValue(el, value) {
  const s = String(value ?? "").trim().toLowerCase();
  const checked = s === "true" || s === "1" || s === "yes" || s === "on";
  if (el.checked !== checked) {
    el.checked = checked;
  }
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  flashFilledField(el);
  return true;
}

export function fillControlValue(el, value) {
  if (!el) return false;
  if (el.tagName === "SELECT") return setSelectValue(el, value);
  const type = (el.type || "text").toLowerCase();
  if (type === "checkbox" || type === "radio") return setCheckableValue(el, value);
  setNativeValue(el, String(value ?? ""));
  return true;
}

export function fillCustomFields(customFields, options = {}) {
  if (!Array.isArray(customFields) || customFields.length === 0) return 0;
  const exclude = options.exclude || new Set();
  const candidates = queryAllSelector("input, select, textarea").filter((el) => {
    if (!isVisible(el) || exclude.has(el)) return false;
    if (el.readOnly || el.disabled) return false;
    if (el.tagName === "INPUT" && SKIP_INPUT_TYPES.has((el.type || "text").toLowerCase())) {
      return false;
    }
    return true;
  });
  if (candidates.length === 0) return 0;

  let filled = 0;
  for (const cf of customFields) {
    if (!cf || typeof cf !== "object") continue;
    const rawName = String(cf.name || "").trim();
    const value = cf.value === undefined || cf.value === null ? "" : String(cf.value);
    if (!rawName || !value) continue;
    const lowerName = rawName.toLowerCase();
    const normName = normalizeHint(rawName);

    const match =
      candidates.find((el) => !exclude.has(el) && (el.id || "").trim().toLowerCase() === lowerName) ||
      candidates.find((el) => !exclude.has(el) && (el.name || "").trim().toLowerCase() === lowerName) ||
      candidates.find(
        (el) => !exclude.has(el) && (el.getAttribute("aria-label") || "").trim().toLowerCase() === lowerName
      ) ||
      candidates.find(
        (el) => !exclude.has(el) && (el.getAttribute("placeholder") || "").trim().toLowerCase() === lowerName
      ) ||
      candidates.find((el) => !exclude.has(el) && getFieldLabelText(el).toLowerCase() === lowerName) ||
      (normName
        ? candidates.find((el) => {
            if (exclude.has(el)) return false;
            const hay = [
              el.id,
              el.name,
              el.getAttribute("aria-label"),
              el.getAttribute("placeholder"),
              getFieldLabelText(el),
            ]
              .filter(Boolean)
              .map(normalizeHint);
            return hay.includes(normName);
          })
        : null);

    if (match && fillControlValue(match, value)) {
      exclude.add(match);
      filled++;
    }
  }
  return filled;
}

// Watch for dynamically revealed/inserted step-2 fields (password or TOTP)
const activeNextStepStops = new WeakMap();

// Watch for dynamically revealed step-2 fields (password or TOTP)
// on the same page within a short TTL and origin-pinned boundary.
export function watchForNextStep(cred, step1Result, options = {}) {
  if (!cred || !step1Result || !options.expectedOrigin) return () => {};
  let needPassword = !step1Result.filledPassword && Boolean(cred.password);
  let needTotp = Boolean(cred.totpCode) && !step1Result.filledTotp;
  if (!needPassword && !needTotp) return () => {};

  const doc = document;
  const prevStop = activeNextStepStops.get(doc);
  if (prevStop) prevStop();

  const expectedOrigin = options.expectedOrigin;
  const ttlMs = Number(options.ttlMs) > 0 ? Number(options.ttlMs) : 60000;
  let observer = null;
  let timer = null;
  let debounceTimer = null;

  const stop = () => {
    if (activeNextStepStops.get(doc) === stop) {
      activeNextStepStops.delete(doc);
    }
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
  };

  const tryResume = () => {
    debounceTimer = null;
    if (!expectedOrigin || location.origin !== expectedOrigin) {
      stop();
      return;
    }
    let lastField = null;
    if (needPassword) {
      const passwords = visibleInputs("password").filter((i) => !isTotpField(i));
      if (passwords.length > 0) {
        setNativeValue(passwords[0], cred.password);
        needPassword = false;
        lastField = passwords[0];
        const customFields = cred.customFields || cred.custom_fields || [];
        if (customFields.length > 0) {
          fillCustomFields(customFields, { exclude: new Set([passwords[0]]) });
        }
      }
    }
    if (needTotp && fillTotpField(cred.totpCode)) {
      needTotp = false;
      lastField = findTotpFields()[0] || findSegmentedTotpGroups()[0]?.[0] || lastField;
    }
    if (options.autoSubmit && lastField) {
      submitLoginForm(lastField);
    }
    if (!needPassword && !needTotp) {
      stop();
    }
  };

  const scheduleResume = () => {
    if (debounceTimer) return;
    debounceTimer = setTimeout(tryResume, 0);
  };

  activeNextStepStops.set(doc, stop);
  if (typeof MutationObserver === "function" && doc.documentElement) {
    observer = new MutationObserver(scheduleResume);
    observer.observe(doc.documentElement, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["style", "class", "hidden", "disabled"],
    });
  }
  timer = setTimeout(stop, ttlMs);
  return stop;
}

// ── Credit card detection & fill ──
const CARD_FIELD_RULES = [
  ["cc-name", /\b(card\s*holder(\s*name)?|name\s*on\s*card|(credit\s*)?card\s*name|cc\s*name)\b/i],
  ["cc-number", /\b(card\s*num(ber)?|cc\s*num(ber)?|card\s*no|credit\s*card(?!\s*(name|holder|exp|cvv|cvc|code)))\b/i],
  ["cc-exp-month", /\b(exp\s*month|cc\s*exp\s*month|card\s*month)\b/i],
  ["cc-exp-year", /\b(exp\s*year|cc\s*exp\s*year|card\s*year)\b/i],
  ["cc-exp", /\b(expir(y|ation)?|exp\s*date|cc\s*exp|mm\s*\/\s*yy(yy)?)\b/i],
  ["cc-csc", /\b(cvv|cvc|csc|cid|cvn|security\s*code|card\s*code)\b/i],
];

function classifyCardField(el) {
  const acTokens = (el.getAttribute("autocomplete") || "")
    .trim()
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean);
  for (const tok of acTokens) {
    if (tok.startsWith("cc-")) return tok;
  }
  const hints = [
    el.name,
    el.id,
    el.getAttribute("aria-label"),
    el.getAttribute("placeholder"),
    getFieldLabelText(el),
  ]
    .filter(Boolean)
    .join(" ")
    .replace(/[_-]+/g, " ");
  if (!hints) return null;
  for (const [kind, re] of CARD_FIELD_RULES) {
    if (re.test(hints)) return kind;
  }
  return null;
}

function formatCardExp(expMonth, expYear, el) {
  const mmRaw = String(expMonth || "").replace(/\D+/g, "");
  const yyRaw = String(expYear || "").replace(/\D+/g, "");
  if (!mmRaw || !yyRaw) return "";
  const mm = mmRaw.padStart(2, "0");
  const yyyy = yyRaw.length === 2 ? `20${yyRaw}` : yyRaw;
  const yy = yyyy.slice(-2);
  const ml = parseInt(el.getAttribute("maxlength"), 10);
  if (Number.isFinite(ml) && ml === 4) return `${mm}${yy}`;
  const ph = (el.getAttribute("placeholder") || "").toLowerCase();
  const useFullYear = ph.includes("yyyy") || (Number.isFinite(ml) && ml >= 7 && ml <= 9);
  return useFullYear ? `${mm}/${yyyy}` : `${mm}/${yy}`;
}

export function fillCardForm(card) {
  if (!card || typeof card !== "object") return { filledFields: 0 };
  const candidates = queryAllSelector("input, select").filter((el) => {
    if (!isVisible(el) || el.readOnly || el.disabled) return false;
    if (el.tagName === "INPUT" && SKIP_INPUT_TYPES.has((el.type || "text").toLowerCase())) {
      return false;
    }
    return true;
  });

  const expMonth = String(card.exp_month || "").replace(/\D+/g, "");
  const expMonthPadded = expMonth ? expMonth.padStart(2, "0") : "";
  const expYearRaw = String(card.exp_year || "").replace(/\D+/g, "");
  const expYear4 = expYearRaw.length === 2 ? `20${expYearRaw}` : expYearRaw;
  const expYear2 = expYear4.slice(-2);

  const filledSet = new Set();
  let filledFields = 0;

  for (const el of candidates) {
    const kind = classifyCardField(el);
    if (!kind) continue;

    let ok = false;
    if (kind === "cc-name" && card.cardholder_name) {
      ok = fillControlValue(el, card.cardholder_name);
    } else if (kind === "cc-given-name" && card.cardholder_name) {
      const first = String(card.cardholder_name).trim().split(/\s+/)[0] || "";
      if (first) ok = fillControlValue(el, first);
    } else if (kind === "cc-family-name" && card.cardholder_name) {
      const parts = String(card.cardholder_name).trim().split(/\s+/);
      const last = parts.length > 1 ? parts.slice(1).join(" ") : "";
      if (last) ok = fillControlValue(el, last);
    } else if (kind === "cc-number" && card.number) {
      ok = fillControlValue(el, card.number);
    } else if (kind === "cc-csc" && card.code) {
      ok = fillControlValue(el, card.code);
    } else if (kind === "cc-type" && card.brand) {
      ok = fillControlValue(el, card.brand);
    } else if (kind === "cc-exp") {
      const formatted = formatCardExp(expMonth, expYear4, el);
      if (formatted) ok = fillControlValue(el, formatted);
    } else if (kind === "cc-exp-month" && expMonthPadded) {
      if (el.tagName === "SELECT") {
        ok = setSelectValue(el, expMonthPadded) || setSelectValue(el, String(Number(expMonth)));
      } else {
        ok = fillControlValue(el, expMonthPadded);
      }
    } else if (kind === "cc-exp-year" && expYear4) {
      if (el.tagName === "SELECT") {
        ok = setSelectValue(el, expYear4) || setSelectValue(el, expYear2);
      } else {
        const ml = parseInt(el.getAttribute("maxlength"), 10);
        ok = fillControlValue(el, Number.isFinite(ml) && ml === 2 ? expYear2 : expYear4);
      }
    }

    if (ok) {
      filledSet.add(el);
      filledFields++;
    }
  }

  const customFields = card.customFields || card.custom_fields || [];
  if (customFields.length > 0) {
    filledFields += fillCustomFields(customFields, { exclude: filledSet });
  }
  return { filledFields };
}

export function isTextLike(input) {
  const t = (input.type || "text").toLowerCase();
  return t === "text" || t === "email" || t === "tel" || t === "username";
}

export function isVisible(el) {
  if (!el || !el.getBoundingClientRect) return false;
  const rect = el.getBoundingClientRect();
  if (rect.width < 2 || rect.height < 2) return false;
  // Reject negative off-screen positioning in document coordinates so
  // honeypots (left: -9999px / top: -9999px) fail while scrolled forms stay valid.
  const docRight = rect.right + (window.scrollX || 0);
  const docBottom = rect.bottom + (window.scrollY || 0);
  if (docRight <= 0 || docBottom <= 0) return false;
  let cur = el;
  while (cur && cur.nodeType === 1) {
    const style = window.getComputedStyle(cur);
    if (style.display === "none" || style.visibility === "hidden") return false;
    if (style.opacity !== undefined && style.opacity !== "" && Number(style.opacity) < 0.1) {
      return false;
    }
    cur = cur.parentElement || (cur.parentNode && cur.parentNode.nodeType === 11 ? cur.parentNode.host : null);
  }
  return true;
}

// Set a value the way React/Vue/Svelte can hear: native setter + input event.
export function setNativeValue(el, value) {
  const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  try {
    setter ? setter.call(el, value) : (el.value = value);
  } catch {
    el.value = value;
  }
  el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  flashFilledField(el);
}

// Visual fill confirmation: the brand-lime ring pops once, then the field
// breathes a neon halo three times (~0.55s per bright-dim-bright cycle) and
// the final frame lands back on transparent so the field returns to its
// normal look with no glow. One
// keyframe timeline rather than two animations because both effects paint
// box-shadow and the last animation on a property wins. Implemented as a
// class + injected keyframes (NOT inline styles) so the field's own
// box-shadow and transitions are left untouched once the class comes off.
// One stylesheet per document, reused across fills.
const FLASH_STYLE_ID = "baluard-fill-flash-style";
const FLASH_CLASS = "baluard-fill-flash";
export function flashFilledField(el) {
  if (!el || !el.classList) return;
  const doc = el.ownerDocument;
  if (!doc.getElementById(FLASH_STYLE_ID)) {
    const style = doc.createElement("style");
    style.id = FLASH_STYLE_ID;
    style.textContent =
      "@keyframes baluard-fill-glow{" +
      "0%{box-shadow:0 0 0 0 rgba(179,229,92,0)}" +
      "10%{box-shadow:0 0 0 4px rgba(179,229,92,.75)}" +
      "25%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}" +
      "40%{box-shadow:0 0 3px -1px rgba(179,229,92,.4)}" +
      "55%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}" +
      "70%{box-shadow:0 0 3px -1px rgba(179,229,92,.4)}" +
      "85%{box-shadow:0 0 12px 0 rgba(179,229,92,.7)}" +
      "100%{box-shadow:0 0 0 0 rgba(179,229,92,0)}}" +
      `.${FLASH_CLASS}{animation:baluard-fill-glow 1.65s ease-in-out}`;
    (doc.head || doc.documentElement).appendChild(style);
  }
  // Restart the animation on repeat fills of the same field.
  el.classList.remove(FLASH_CLASS);
  void el.offsetWidth;
  el.classList.add(FLASH_CLASS);
  clearTimeout(el.__baluardFlashTimer);
  el.__baluardFlashTimer = setTimeout(() => {
    el.classList.remove(FLASH_CLASS);
    delete el.__baluardFlashTimer;
  }, 1700);
}

// ── TOTP field detection ──
// Precedence (do not reorder — KeePassXC #1785 shipped exactly this class
// of bug when a heuristic overrode the explicit attribute):
//   1. hard safety floor: segmented boxes (maxlength<=1) are rejected
//      BEFORE the explicit attribute. A 6-digit code in a 1-char box
//      silently truncates and corrupts manual entry. No signal overrides
//      this — not even autocomplete="one-time-code".
//   2. autocomplete="one-time-code" — explicit, trusted over all heuristics
//   3. ignore hints — search boxes, commerce/postal codes
//   4. strong name — substring inside name/id identifiers (Bitwarden-style
//      AppearsWithin), whole-value match on placeholder/aria-label
//   5. ambiguous token + corroboration — numeric inputmode/pattern/maxlength
// Bitwarden-parity name list. Their spellings collapse onto these after
// normalizeHint ("security code" -> "securitycode"), so nothing is missing.
const TOTP_FIELD_NAMES = [
  "2facode",
  "approvalscode",
  "mfacode",
  "onetimecode",
  "onetimepassword",
  "otccode",
  "otcconfirmation",
  "otpcode",
  "secondfactor",
  "securitycode",
  "totp",
  "totpcode",
  "twofa",
  "twofactor",
  "twofactorcode",
  "verificationcode",
];
const TOTP_NAME_SET = new Set(TOTP_FIELD_NAMES);
// Substring search over name/id only — never over placeholder/aria-label
// prose, where "Password or one-time code" must not reclassify a login box.
const TOTP_NAME_RE = new RegExp(TOTP_FIELD_NAMES.join("|"));

// Match only as whole tokens, never substrings: "discountcode" must not
// match "code" (KeePassXC #2856: postcode, product_code, language code...).
const AMBIGUOUS_TOTP_NAMES = new Set(["code", "otp", "pin", "2fa", "mfa", "otc"]);

const TOTP_IGNORE_TOKENS = new Set([
  "captcha",
  "forgot",
  "search",
  "query",
  "find",
  "go",
  "zip",
  "postal",
  "postcode",
  "promo",
  "coupon",
  "discount",
  "product",
  "language",
  "reference",
  "redirect",
  "phone",
  "country",
  "dial",
  "area",
  "tel",
  "currency",
  "tax",
  "cvv",
  "cvc",
  "csc",
  // Payment context: CVV boxes share OTP-ish names ("card security code").
  "card",
  "payment",
  // TOTP setup/admin metadata: a secret or issuer field is not a code box.
  "secret",
  "seed",
  "uri",
  "url",
  "issuer",
  "label",
  "nickname",
  "length",
  "period",
  "algorithm",
]);

function normalizeHint(s) {
  return (s || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

// Classify an input as a one-time-code box. Returns -1 when it is not one,
// else the evidence tier (explicit autocomplete > strong name > ambiguous
// token), so consumers can prefer the strongest signal over DOM order.
// Used by fillLoginForm (B10 exclusion), isUsernameField, and inline.js
// (icon targeting + code-only fill mode).
export function totpFieldTier(input) {
  if (!input || input.tagName !== "INPUT") return -1;
  const type = (input.type || "text").toLowerCase();
  if (!(isTextLike(input) || type === "number" || type === "password")) return -1;
  // A readonly or disabled field cannot receive a typed code.
  if (input.readOnly || input.disabled) return -1;
  const ml = parseInt(input.getAttribute("maxlength"), 10);
  const size = parseInt(input.getAttribute("size"), 10);
  // Segmented per-digit boxes cannot receive a full code.
  if (Number.isFinite(ml) && ml <= 1) return -1;
  if (Number.isFinite(size) && size === 1 && !Number.isFinite(ml)) return -1;
  // autocomplete is a space-separated token list.
  const acTokens = (input.getAttribute("autocomplete") || "")
    .trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (acTokens.includes("one-time-code")) return 0;
  if (acTokens.some((t) => t.startsWith("cc-"))) return -1;
  const idAttrs = [
    input.name,
    input.id,
    input.getAttribute("data-testid"),
    input.getAttribute("data-qa"),
    input.getAttribute("data-test"),
  ].filter(Boolean);
  const textAttrs = [input.getAttribute("placeholder"), input.getAttribute("aria-label")].filter(Boolean);
  // camelCase must split ("phoneVerificationCode" -> phone + verification +
  // code) or glued identifiers slip past the token guards.
  const tokensOf = (s) =>
    String(s)
      .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean);
  const idTokens = idAttrs.flatMap(tokensOf);
  const allTokens = [...idTokens, ...textAttrs.flatMap(tokensOf)];
  // Identifier ignore tokens are a hard reject; prose ignore tokens only
  // veto the ambiguous path, so a "code from your phone" placeholder does
  // not kill a strongly named field.
  if (idTokens.some((t) => TOTP_IGNORE_TOKENS.has(t))) return -1;
  // CVV fields are 3-4 digits (incl. Amex CID maxlength=4); real OTP boxes
  // are 5+. No upper bound: a generous maxlength is still an OTP field.
  if (Number.isFinite(ml) && ml < 5) return -1;
  if (idAttrs.some((a) => TOTP_NAME_RE.test(normalizeHint(a)))) return 1;
  if (textAttrs.some((a) => TOTP_NAME_SET.has(normalizeHint(a)))) return 1;
  const patternQuant = /(?:\\d|\[0-9\])\{(\d+)\}/.exec(
    input.getAttribute("pattern") || ""
  );
  const corroborated =
    (input.getAttribute("inputmode") || "").toLowerCase() === "numeric" ||
    (!!patternQuant && +patternQuant[1] >= 4 && +patternQuant[1] <= 8) ||
    (Number.isFinite(ml) && ml >= 5 && ml <= 8);
  if (!corroborated) return -1;
  if (allTokens.some((t) => TOTP_IGNORE_TOKENS.has(t))) return -1;
  return allTokens.some((t) => AMBIGUOUS_TOTP_NAMES.has(t)) ? 2 : -1;
}

export function isTotpField(input) {
  return totpFieldTier(input) >= 0;
}

// All visible TOTP fields on the page, strongest evidence first (DOM order
// within a tier): a weak match earlier in the document must not steal
// fields[0] from an explicit autocomplete=one-time-code box.
export function findTotpFields() {
  return queryAllSelector("input")
    .filter((i) => isVisible(i))
    .map((i) => ({ input: i, tier: totpFieldTier(i) }))
    .filter((e) => e.tier >= 0)
    .sort((a, b) => a.tier - b.tier)
    .map((e) => e.input);
}

function isSingleDigitBox(input) {
  if (!input || input.tagName !== "INPUT" || !isVisible(input)) return false;
  const type = (input.type || "text").toLowerCase();
  if (!(isTextLike(input) || type === "number" || type === "password")) return false;
  if (input.readOnly || input.disabled) return false;
  const ml = parseInt(input.getAttribute("maxlength"), 10);
  const size = parseInt(input.getAttribute("size"), 10);
  return (Number.isFinite(ml) && ml === 1) || (Number.isFinite(size) && size === 1 && !Number.isFinite(ml));
}

const TOTP_IGNORE_RES = Array.from(TOTP_IGNORE_TOKENS).map((bad) => new RegExp(`\\b${bad}\\b`));

function isSegmentedOtpGroup(group) {
  if (group.length < 4 || group.length > 8) return false;
  let hasSignal = false;
  for (const el of group) {
    const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
    if (ac.includes("cc-")) return false;
    if (ac.includes("one-time-code")) hasSignal = true;
    const hints = [
      el.name,
      el.id,
      el.getAttribute("aria-label"),
      el.getAttribute("data-testid"),
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    for (const badRe of TOTP_IGNORE_RES) {
      if (badRe.test(hints)) return false;
    }
    if (
      TOTP_NAME_RE.test(normalizeHint(hints)) ||
      /\b(otp|code|pin|2fa|mfa|otc|digit)\b/.test(hints) ||
      (el.getAttribute("inputmode") || "").toLowerCase() === "numeric" ||
      (el.getAttribute("pattern") || "").includes("[0-9]") ||
      (el.getAttribute("pattern") || "").includes("\\d")
    ) {
      hasSignal = true;
    }
  }
  return hasSignal;
}

export function findSegmentedTotpGroups() {
  const inputs = queryAllSelector("input").filter(isVisible);
  const groups = [];
  let current = [];
  const flush = () => {
    if (isSegmentedOtpGroup(current)) groups.push(current);
    current = [];
  };
  for (const input of inputs) {
    if (!isSingleDigitBox(input)) {
      flush();
      continue;
    }
    const prev = current[current.length - 1];
    if (
      current.length === 0 ||
      (prev.form && prev.form === input.form) ||
      prev.parentElement === input.parentElement
    ) {
      current.push(input);
    } else {
      flush();
      current.push(input);
    }
  }
  flush();
  return groups;
}

export function findSegmentedTotpGroup(input) {
  if (!isSingleDigitBox(input)) return [];
  return findSegmentedTotpGroups().find((g) => g.includes(input)) || [];
}

export function isSegmentedTotpField(input) {
  if (!isSingleDigitBox(input)) return false;
  return findSegmentedTotpGroup(input).length > 0;
}

export function fillSegmentedTotpGroup(group, totpCode) {
  const code = String(totpCode || "");
  const count = Math.min(group.length, code.length);
  for (let i = 0; i < count; i++) {
    group[i].dispatchEvent(
      new KeyboardEvent("keydown", { bubbles: true, cancelable: true, composed: true, key: code[i] })
    );
    setNativeValue(group[i], code[i]);
    group[i].dispatchEvent(
      new KeyboardEvent("keyup", { bubbles: true, cancelable: true, composed: true, key: code[i] })
    );
  }
}

// Username-ish hints. Word-boundary regex so "mailchimp" does not count as
// "mail". Applied to name/id/placeholder/autocomplete/aria-label.
const USERNAME_HINT = /\b(user|username|email|e-mail|login|log-in|signin|sign-in|account|mail)\b/i;

// Should the inline icon appear on this field? (Used by inline.js only.)
//
// True for password fields and for text-like fields that look like a
// username input. A generic text box (site search, newsletter signup) must
// NOT grow our icon — every false positive is noise the user learns to
// ignore, and hint-based matching keeps the icon rare enough to stay
// meaningful.
export function isUsernameField(input) {
  if (!input || input.tagName !== "INPUT") return false;
  // B10: an OTP field never counts as a username field (it gets its own
  // icon path in inline.js) and is never a username fill target.
  if (isTotpField(input)) return false;
  const type = (input.type || "text").toLowerCase();
  if (type === "password") return true;
  if (!isTextLike(input)) return false;
  const autocomplete = (input.getAttribute("autocomplete") || "").toLowerCase();
  if (autocomplete === "username" || autocomplete === "email" || autocomplete === "current-password") return true;
  const hints = [input.name, input.id, input.getAttribute("placeholder"), input.getAttribute("aria-label")]
    .filter(Boolean)
    .join(" ");
  if (USERNAME_HINT.test(hints)) return true;
  // No explicit hints: a text-like input directly followed by a password
  // field in the same form is almost always the username box.
  if (input.form) {
    const all = Array.from(Element.prototype.querySelectorAll.call(input.form, "input"));
    const next = all[all.indexOf(input) + 1];
    if (next && (next.type || "").toLowerCase() === "password") return true;
  }
  return false;
}
