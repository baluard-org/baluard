import { createSignal, createMemo, createEffect, onSettled, Show, For } from "solid-js";
import { Transition } from "../lib/transition";
import { useAuth } from "../context/AuthContext.jsx";
import { useVault } from "../context/VaultContext.jsx";
import { useI18n } from "../i18n/index.jsx";
import { daemon } from "../lib/daemon.js";
import { copyToClipboard } from "../lib/clipboard.js";
import { toastSuccess, toastError } from "../context/toastSignal.js";
import {
  buildEntrySearchItems,
  buildSettingsRegistry,
  entryQuickCopyCapabilities,
  isOpenPaletteShortcut,
  quickCopyActionForEvent,
  searchPalette,
} from "../lib/commandPaletteSearch.js";
import FocusTrap, { canTogglePaletteFromTopTrap, isTopTrapContainer } from "./FocusTrap.jsx";
import { IconSearch, IconCog, IconCheck, IconKey, IconLock, IconX } from "./Icon.jsx";

function KeyCombo(props) {
  return (
    <span class={`inline-flex items-center ${props.isMac ? "gap-[3px]" : "gap-[1px]"}`}>
      <span>{props.mod}</span>
      <span>{props.keyLabel}</span>
    </span>
  );
}

function ModBadge(props) {
  return (
    <kbd
      aria-hidden="true"
      class="palette-keycap inline-flex items-center justify-center min-w-[1.5rem] px-1.5 py-0.5 rounded-md text-[11px] font-mono font-bold leading-none"
    >
      {props.children}
    </kbd>
  );
}

export default function CommandPalette(props) {
  const auth = useAuth();
  const vault = useVault();
  const { t } = useI18n();

  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  const isMac = ua.includes("Mac");
  const isLinux = ua.includes("Linux");
  const modLabel = isMac ? "⌘" : "Ctrl+";

  const [open, setOpen] = createSignal(false);
  const [query, setQuery] = createSignal("");
  const [activeKey, setActiveKey] = createSignal(null);
  const [copiedKey, setCopiedKey] = createSignal(null);
  const [copyingKey, setCopyingKey] = createSignal(null);
  const [statusMessage, setStatusMessage] = createSignal("");
  const [inputFocused, setInputFocused] = createSignal(false);

  let dialogRef;
  let inputRef;
  let listRef;
  let copiedTimer;
  let sessionGen = 0;
  let lastOpenSeq = vault.paletteOpenSeq?.() ?? 0;

  const settingsRegistry = createMemo(() =>
    buildSettingsRegistry(t, {
      isMac,
      isLinux,
      runInBackground: vault.runInBackgroundPref?.() ?? true,
    }),
  );
  const entryItems = createMemo(() =>
    buildEntrySearchItems(
      vault.ciphers?.() || [],
      vault.otherVaultCiphers?.() || [],
      vault.folders?.() || [],
    ),
  );
  const results = createMemo(() =>
    searchPalette(query(), {
      entries: entryItems(),
      settings: settingsRegistry(),
    }),
  );

  const flatItems = createMemo(() => {
    const r = results();
    return [
      ...r.entries.map((entry) => ({ kind: "entry", itemKey: `entry:${entry.key}`, ...entry })),
      ...r.settings.map((setting) => ({ kind: "setting", itemKey: `setting:${setting.id}`, ...setting })),
    ];
  });

  const activeIndex = createMemo(() => {
    const items = flatItems();
    if (!items.length) return -1;
    const key = activeKey();
    if (key) {
      const idx = items.findIndex((it) => it.itemKey === key);
      if (idx !== -1) return idx;
    }
    return 0;
  });

  const activeItem = createMemo(() => {
    const idx = activeIndex();
    return idx >= 0 ? flatItems()[idx] || null : null;
  });

  const activeEntryCaps = createMemo(() => {
    const item = activeItem();
    if (!item || item.kind !== "entry") return { username: false, password: false, totp: false };
    return entryQuickCopyCapabilities(item.cipher);
  });

  const activeOptionId = () => {
    const idx = activeIndex();
    return idx >= 0 ? `palette-option-${idx}` : undefined;
  };

  const ariaResultsSummary = createMemo(() => {
    const count = flatItems().length;
    if (count === 0) return t("commandPalette.noResults");
    if (count === 1) return t("commandPalette.resultCountOne");
    return t("commandPalette.resultCount", { count });
  });

  function openPalette() {
    if (auth.status() !== "unlocked") return;
    sessionGen += 1;
    if (copiedTimer) {
      clearTimeout(copiedTimer);
      copiedTimer = null;
    }
    setQuery("");
    setActiveKey(null);
    setCopiedKey(null);
    setCopyingKey(null);
    setStatusMessage("");
    setOpen(true);
  }

  function close() {
    sessionGen += 1;
    if (copiedTimer) {
      clearTimeout(copiedTimer);
      copiedTimer = null;
    }
    setOpen(false);
    setQuery("");
    setActiveKey(null);
    setCopiedKey(null);
    setCopyingKey(null);
    setStatusMessage("");
    setInputFocused(false);
  }

  function showCopied(feedbackId, toastKey, gen) {
    if (gen !== sessionGen || !open() || auth.status() !== "unlocked") return;
    const msg = t(toastKey);
    setCopiedKey(feedbackId);
    setStatusMessage(msg);
    toastSuccess(msg);
    if (copiedTimer) clearTimeout(copiedTimer);
    copiedTimer = setTimeout(() => {
      if (gen !== sessionGen) return;
      setCopiedKey((current) => (current === feedbackId ? null : current));
    }, 1500);
  }

  function refocusInput() {
    queueMicrotask(() => {
      if (open()) inputRef?.focus?.();
    });
  }

  function runCopyAction(item, action, { fromClick = false } = {}) {
    if (!item || item.kind !== "entry") return;
    if (!open() || auth.status() !== "unlocked") return;

    const cipher = item.cipher;
    const caps = entryQuickCopyCapabilities(cipher);
    if (!caps[action]) return;

    const feedbackId = `${item.key}:${action}`;
    const gen = sessionGen;

    const doCopy = async () => {
      if (gen !== sessionGen || !open() || auth.status() !== "unlocked") return;
      if (action === "username") {
        await copyToClipboard(cipher.username);
        showCopied(feedbackId, "commandPalette.copiedUsername", gen);
        return;
      }
      if (action === "password") {
        await copyToClipboard(cipher.password);
        showCopied(feedbackId, "commandPalette.copiedPassword", gen);
        return;
      }
      if (action === "totp") {
        const id = cipher.id || cipher._meta?.id;
        if (!id) return;
        setCopyingKey(feedbackId);
        try {
          const data = JSON.parse(
            await daemon("cipher.totp_code", id, cipher._vault?.slug || null),
          );
          if (gen !== sessionGen || !open() || auth.status() !== "unlocked") return;
          if (!data?.code) throw new Error("empty totp");
          await copyToClipboard(data.code);
          showCopied(feedbackId, "commandPalette.copiedTotp", gen);
        } catch {
          if (gen === sessionGen && open() && auth.status() === "unlocked") {
            toastError(t("entry.totpUnavailable"));
          }
        } finally {
          if (gen === sessionGen) {
            setCopyingKey((current) => (current === feedbackId ? null : current));
          }
          if (fromClick) refocusInput();
        }
      }
    };

    if (fromClick && action !== "totp") {
      refocusInput();
    }

    if (action === "password" && cipher.reprompt === true) {
      // Fail closed if the reprompt modal bridge is unavailable.
      if (typeof window.__baluardReprompt?.show !== "function") return;
      window.__baluardReprompt.show(() => {
        void doCopy();
      });
      return;
    }

    void doCopy();
  }

  function activateItem(item) {
    if (!item) return;
    if (item.kind === "entry") {
      const ok = props.onSelectEntry?.(item.cipher);
      if (ok === false) return;
      close();
      return;
    }
    if (item.kind === "setting") {
      close();
      vault.openSettings?.({
        tab: item.tab,
        subTab: item.subTab,
        settingId: item.settingId,
        expandAdvanced: item.expandAdvanced,
        focusSelector: item.focusSelector,
      });
    }
  }

  function moveActive(delta) {
    const items = flatItems();
    if (!items.length) return;
    const current = activeIndex();
    const nextIdx = (current + delta + items.length) % items.length;
    setActiveKey(items[nextIdx].itemKey);
  }

  createEffect(
    () => ({ status: auth.status(), isOpen: open() }),
    ({ status, isOpen }) => {
      if (status !== "unlocked" && isOpen) close();
    },
  );

  createEffect(
    () => vault.paletteOpenSeq?.() ?? 0,
    (seq) => {
      if (seq === lastOpenSeq) return;
      lastOpenSeq = seq;
      if (canTogglePaletteFromTopTrap(dialogRef)) {
        openPalette();
      }
    },
  );

  createEffect(
    () => query(),
    () => {
      setActiveKey(null);
    },
  );

  createEffect(
    () => (open() ? activeIndex() : -1),
    (idx) => {
      if (idx < 0 || !listRef) return;
      const el = listRef.querySelector(`[data-palette-index="${idx}"]`);
      el?.scrollIntoView?.({ block: "nearest" });
    },
  );

  createEffect(
    () => open(),
    (isOpen) => {
      if (!isOpen) return;
      requestAnimationFrame(() => inputRef?.focus?.());
    },
  );

  onSettled(() => {
    function handleWindowKeyDown(e) {
      if (e.isComposing || e.repeat) return;

      if (isOpenPaletteShortcut(e, isMac)) {
        if (auth.status() !== "unlocked") return;
        if (!canTogglePaletteFromTopTrap(dialogRef)) return;
        e.preventDefault();
        e.stopPropagation();
        if (open()) {
          close();
        } else {
          openPalette();
        }
        return;
      }

      if (!open() || auth.status() !== "unlocked") return;
      if (!isTopTrapContainer(dialogRef)) return;
      if (dialogRef && e.target && !dialogRef.contains(e.target)) return;

      const copyAction = quickCopyActionForEvent(e, isMac);
      if (copyAction) {
        // Always suppress WebView print dialog on Cmd/Ctrl+P while palette is open.
        if (copyAction === "password") e.preventDefault();
        const item = activeItem();
        if (item?.kind === "entry" && entryQuickCopyCapabilities(item.cipher)[copyAction]) {
          e.preventDefault();
          e.stopPropagation();
          runCopyAction(item, copyAction);
        }
      }
    }

    window.addEventListener("keydown", handleWindowKeyDown);
    return () => {
      window.removeEventListener("keydown", handleWindowKeyDown);
      if (copiedTimer) clearTimeout(copiedTimer);
    };
  });

  function handleInputKeyDown(e) {
    if (e.isComposing) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveActive(1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      moveActive(-1);
    } else if (e.key === "Enter") {
      if (e.repeat) return;
      e.preventDefault();
      activateItem(activeItem());
    }
  }

  function matchHintLabel(hint) {
    if (!hint) return "";
    if (hint.field === "customField" || hint.field === "customFieldName") {
      return hint.label ? `${hint.label}: ${hint.value}` : hint.value;
    }
    return `${t(`commandPalette.field.${hint.field}`)}: ${hint.value}`;
  }

  function QuickCopyPill(pillProps) {
    const feedbackId = () => `${pillProps.item.key}:${pillProps.action}`;
    const isCopied = () => copiedKey() === feedbackId();
    const isBusy = () => copyingKey() === feedbackId();
    const keyShortcut = () => `${isMac ? "Meta" : "Control"}+${pillProps.keyLabel}`;
    const entryName = () => pillProps.item.name || t("commandPalette.untitledEntry");
    return (
      <button
        type="button"
        data-testid={`palette-copy-${pillProps.action}-${pillProps.item.key}`}
        aria-label={t("commandPalette.copyActionAria", {
          action: pillProps.label,
          name: entryName(),
        })}
        aria-keyshortcuts={keyShortcut()}
        onClick={(e) => {
          e.stopPropagation();
          runCopyAction(pillProps.item, pillProps.action, { fromClick: true });
        }}
        disabled={isBusy()}
        class={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-semibold transition-all duration-[var(--motion-duration-fast)] cursor-pointer shrink-0 disabled:opacity-60 ${
          isCopied()
            ? "border-[var(--color-success)]/40 bg-[var(--color-success)]/15 text-[var(--color-success)]"
            : "border-[var(--color-border)] bg-[var(--color-card)] text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)]"
        }`}
        title={`${pillProps.label} (${modLabel}${pillProps.keyLabel})`}
      >
        <Show when={isCopied()} fallback={<span>{pillProps.label}</span>}>
          <span class="copy-feedback inline-flex items-center">
            <IconCheck class="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          </span>
          <span>{t("commandPalette.copiedShort")}</span>
        </Show>
        <kbd aria-hidden="true" class="palette-keycap inline-flex items-center justify-center px-1.5 py-0.5 rounded text-[11px] font-mono font-bold leading-none">
          <KeyCombo isMac={isMac} mod={modLabel} keyLabel={pillProps.keyLabel} />
        </kbd>
      </button>
    );
  }

  return (
    <Transition name="palette-fade">
      <Show when={open() && auth.status() === "unlocked"}>
        <div
          data-testid="command-palette"
          class="fixed inset-0 z-[120] bg-black/60 backdrop-blur-[2px] flex items-start justify-center pt-[12vh] px-4"
          onClick={() => close()}
        >
          <div
            ref={dialogRef}
            role="dialog"
            aria-modal="true"
            aria-label={t("commandPalette.title")}
            class="palette-dialog-enter w-full max-w-2xl bg-[var(--color-card)] border border-[var(--color-border)] rounded-2xl shadow-2xl overflow-hidden flex flex-col max-h-[70vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <FocusTrap containerRef={() => dialogRef} allowPalette={true} onEscape={close} />

            {/* Screen-reader live status for result counts and copy feedback */}
            <div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
              {statusMessage() || ariaResultsSummary()}
            </div>

            {/* Search input */}
            <div class="command-palette-search flex items-center gap-3 px-4 py-3.5 border-b border-[var(--color-border)] bg-[var(--color-sidebar)]/40 shrink-0">
              <IconSearch class="w-4 h-4 text-[var(--color-muted)] shrink-0" aria-hidden="true" />
              <div class="relative flex-1 min-w-0 flex items-center">
                <Show when={inputFocused() && query().length === 0}>
                  <span
                    data-testid="command-palette-caret"
                    aria-hidden="true"
                    class="palette-caret absolute left-0 pointer-events-none"
                  />
                </Show>
                <input
                  ref={inputRef}
                  data-testid="command-palette-input"
                  type="text"
                  role="combobox"
                  aria-autocomplete="list"
                  aria-expanded="true"
                  aria-controls="command-palette-grid"
                  aria-activedescendant={activeOptionId()}
                  value={query()}
                  onFocus={() => setInputFocused(true)}
                  onBlur={() => setInputFocused(false)}
                  onInput={(e) => {
                    setStatusMessage("");
                    setQuery(e.currentTarget.value);
                  }}
                  onKeyDown={handleInputKeyDown}
                  placeholder={t("commandPalette.placeholder")}
                  aria-label={t("commandPalette.placeholder")}
                  autocomplete="off"
                  spellcheck={false}
                  class={`w-full min-w-0 pl-[6px] bg-transparent text-base text-[var(--color-text)] placeholder:text-[var(--color-muted)] outline-none ${
                    inputFocused() && query().length === 0 ? "palette-caret-hidden" : ""
                  }`}
                />
              </div>
              <button
                type="button"
                onClick={close}
                aria-label={t("entry.close")}
                class="p-1 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors duration-[var(--motion-duration-fast)] cursor-pointer"
              >
                <IconX class="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>

            {/* Results: WAI-ARIA grid allows action buttons in sibling gridcells on the active row */}
            <div
              id="command-palette-grid"
              ref={listRef}
              class="flex-1 min-h-0 overflow-y-auto p-2 space-y-3"
              role="grid"
              aria-readonly="true"
              aria-label={t("commandPalette.title")}
            >
              <Show when={flatItems().length === 0}>
                <div class="py-10 text-center text-sm text-[var(--color-muted)]">
                  {t("commandPalette.noResults")}
                </div>
              </Show>

              <Show when={results().entries.length > 0}>
                <div class="space-y-1" role="rowgroup" aria-labelledby="command-palette-group-entries">
                  <div
                    id="command-palette-group-entries"
                    role="presentation"
                    class="px-3 py-1 text-[11px] font-extrabold uppercase tracking-wider text-[var(--color-muted)]"
                  >
                    {t("commandPalette.groupEntries")}
                  </div>
                  <For each={results().entries}>
                    {(item, i) => {
                      const entryItem = () => ({
                        kind: "entry",
                        itemKey: `entry:${item.key}`,
                        ...item,
                      });
                      const isSelected = () => activeIndex() === i();
                      const caps = () => entryQuickCopyCapabilities(item.cipher);
                      return (
                        <div
                          id={`palette-option-${i()}`}
                          data-palette-index={i()}
                          data-testid={`palette-entry-${item.key}`}
                          role="row"
                          aria-selected={isSelected() ? "true" : "false"}
                          onMouseMove={() => {
                            if (activeKey() !== entryItem().itemKey) {
                              setActiveKey(entryItem().itemKey);
                            }
                          }}
                          onClick={() => activateItem(entryItem())}
                          class={`px-3 py-2.5 rounded-xl flex items-center gap-3 cursor-pointer transition-colors duration-100 border ${
                            isSelected()
                              ? "bg-[var(--color-sidebar)] border-[var(--color-primary)]/40"
                              : "bg-transparent border-transparent hover:bg-[var(--color-sidebar)]/60"
                          }`}
                        >
                          <div role="gridcell" class="flex items-center gap-3 flex-1 min-w-0">
                            <div class="w-8 h-8 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)] flex items-center justify-center text-[var(--color-primary-strong)] shrink-0">
                              <IconKey class="w-4 h-4" aria-hidden="true" />
                            </div>
                            <div class="flex-1 min-w-0">
                              <div class="flex items-center gap-1.5 min-w-0">
                                <span class="text-sm font-bold text-[var(--color-text)] truncate">
                                  {item.name || t("commandPalette.untitledEntry")}
                                </span>
                                <Show when={item.cipher.reprompt === true}>
                                  <span class="inline-flex items-center shrink-0" title={t("entry.repromptLocked")}>
                                    <IconLock class="w-3.5 h-3.5 text-amber-400" aria-hidden="true" />
                                    <span class="sr-only">{t("entry.repromptLocked")}</span>
                                  </span>
                                </Show>
                                <Show when={item.vaultName}>
                                  <span class="px-1.5 py-0.5 rounded-md border border-[var(--color-border)] text-[10px] font-semibold text-[var(--color-muted)] shrink-0">
                                    {item.vaultName}
                                  </span>
                                </Show>
                              </div>
                              <Show
                                when={item.matchHint}
                                fallback={
                                  <Show when={item.cipher.username}>
                                    <div class="text-xs text-[var(--color-muted)] truncate">
                                      {item.cipher.username}
                                    </div>
                                  </Show>
                                }
                              >
                                <div
                                  data-testid={`palette-match-hint-${item.key}`}
                                  class="text-xs text-[var(--color-primary-strong)] truncate"
                                >
                                  {matchHintLabel(item.matchHint)}
                                </div>
                              </Show>
                            </div>
                          </div>

                          <Show when={isSelected()}>
                            <div role="gridcell" class="flex items-center gap-1.5 shrink-0">
                              <Show when={caps().username}>
                                <QuickCopyPill item={entryItem()} action="username" keyLabel="U" label={t("commandPalette.copyUser")} />
                              </Show>
                              <Show when={caps().password}>
                                <QuickCopyPill item={entryItem()} action="password" keyLabel="P" label={t("commandPalette.copyPass")} />
                              </Show>
                              <Show when={caps().totp}>
                                <QuickCopyPill item={entryItem()} action="totp" keyLabel="T" label={t("commandPalette.copyTotp")} />
                              </Show>
                            </div>
                          </Show>
                        </div>
                      );
                    }}
                  </For>
                  <Show when={results().hasMoreEntries}>
                    <div
                      data-testid="palette-more-entries"
                      class="px-3 py-1 text-[11px] text-[var(--color-muted)]"
                    >
                      {t("commandPalette.moreResults", {
                        shown: results().entries.length,
                        total: results().totalEntries,
                      })}
                    </div>
                  </Show>
                </div>
              </Show>

              <Show when={results().settings.length > 0}>
                <div class="space-y-1" role="rowgroup" aria-labelledby="command-palette-group-settings">
                  <div
                    id="command-palette-group-settings"
                    role="presentation"
                    class="px-3 py-1 text-[11px] font-extrabold uppercase tracking-wider text-[var(--color-muted)]"
                  >
                    {t("commandPalette.groupSettings")}
                  </div>
                  <For each={results().settings}>
                    {(setting, i) => {
                      const flatIdx = () => results().entries.length + i();
                      const settingKey = () => `setting:${setting.id}`;
                      const isSelected = () => activeIndex() === flatIdx();
                      return (
                        <div
                          id={`palette-option-${flatIdx()}`}
                          data-palette-index={flatIdx()}
                          data-testid={`palette-setting-${setting.id}`}
                          role="row"
                          aria-selected={isSelected() ? "true" : "false"}
                          onMouseMove={() => {
                            if (activeKey() !== settingKey()) {
                              setActiveKey(settingKey());
                            }
                          }}
                          onClick={() => activateItem({ kind: "setting", itemKey: settingKey(), ...setting })}
                          class={`px-3 py-2.5 rounded-xl flex items-center gap-3 cursor-pointer transition-colors duration-100 border ${
                            isSelected()
                              ? "bg-[var(--color-sidebar)] border-[var(--color-primary)]/40"
                              : "bg-transparent border-transparent hover:bg-[var(--color-sidebar)]/60"
                          }`}
                        >
                          <div role="gridcell" class="flex items-center gap-3 flex-1 min-w-0">
                            <div class="w-8 h-8 rounded-lg bg-[var(--color-card)] border border-[var(--color-border)] flex items-center justify-center text-[var(--color-muted)] shrink-0">
                              <IconCog class="w-4 h-4" aria-hidden="true" />
                            </div>
                            <div class="flex-1 min-w-0">
                              <div class="text-sm font-bold text-[var(--color-text)] truncate">{setting.label}</div>
                              <Show when={setting.description}>
                                <div class="text-xs text-[var(--color-muted)] truncate">{setting.description}</div>
                              </Show>
                            </div>
                          </div>
                          <Show when={isSelected()}>
                            <div role="gridcell" class="text-xs font-semibold text-[var(--color-muted)] shrink-0">
                              {t("commandPalette.jumpToSetting")}
                            </div>
                          </Show>
                        </div>
                      );
                    }}
                  </For>
                </div>
              </Show>
            </div>

            {/* Shortcut legend: cancel left, primary and copy actions right */}
            <div class="px-4 py-3 border-t border-[var(--color-border)] bg-[var(--color-sidebar)]/40 flex flex-wrap items-center justify-between gap-2 text-xs text-[var(--color-muted)] shrink-0">
              <span class="inline-flex items-center gap-1.5">
                <ModBadge>Esc</ModBadge>
                {t("commandPalette.hintClose")}
              </span>
              <div class="flex flex-wrap items-center gap-3">
                <span class="inline-flex items-center gap-1.5">
                  <ModBadge>↵</ModBadge>
                  {t("commandPalette.hintOpen")}
                </span>
                <Show when={activeEntryCaps().username}>
                  <span class="inline-flex items-center gap-1.5">
                    <ModBadge><KeyCombo isMac={isMac} mod={modLabel} keyLabel="U" /></ModBadge>
                    {t("commandPalette.copyUser")}
                  </span>
                </Show>
                <Show when={activeEntryCaps().password}>
                  <span class="inline-flex items-center gap-1.5">
                    <ModBadge><KeyCombo isMac={isMac} mod={modLabel} keyLabel="P" /></ModBadge>
                    {t("commandPalette.copyPass")}
                  </span>
                </Show>
                <Show when={activeEntryCaps().totp}>
                  <span class="inline-flex items-center gap-1.5">
                    <ModBadge><KeyCombo isMac={isMac} mod={modLabel} keyLabel="T" /></ModBadge>
                    {t("commandPalette.copyTotp")}
                  </span>
                </Show>
              </div>
            </div>
          </div>
        </div>
      </Show>
    </Transition>
  );
}
