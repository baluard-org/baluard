import { createSignal, createMemo, For, Show } from "solid-js";
import { useAuth } from "../context/AuthContext.jsx";
import { useI18n } from "../i18n/index.jsx";
import { IconNote, IconCopy, IconCheck, IconDownload } from "./Icon.jsx";
import ThemeToggleFloating from "./ThemeToggleFloating.jsx";
import { useCopyFeedback } from "../lib/useCopyFeedback.js";
import FinalPhraseCheckDialog from "./FinalPhraseCheckDialog.jsx";
import { invoke } from "@tauri-apps/api/core";
import { toastSuccess, toastError } from "../context/toastSignal.js";
import { sanitizeError } from "../lib/utils.js";

/**
 * Recovery phrase presentation + mandatory verification.
 *
 * The user MUST prove they wrote down the recovery phrase by re-entering
 * a random subset of words before they can proceed. This is not
 * security theater — the recovery phrase is the only root authority for
 * total device loss. If the user doesn't actually write it down, they
 * lose the vault permanently when all devices fail.
 *
 * The verification positions are deterministic (derived from the phrase
 * itself) so the same phrase always asks for the same words. This is
 * a UX choice, not a security control: since the full phrase is
 * displayed on screen, the positions are visible to an attacker. The
 * verification proves the user *paid attention and wrote something
 * down*, not that they have cryptographic assurance.
 */
function pickVerificationPositions(phrase) {
  // Hash the phrase to pick 4 stable positions out of 24.
  // Simple FNV-1a: good enough for stable position selection.
  const bytes = new TextEncoder().encode(phrase);
  let hash = 0x811c9dc5;
  for (const b of bytes) {
    hash ^= b;
    hash = (hash * 0x01000193) >>> 0;
  }
  const positions = [];
  let h = hash;
  while (positions.length < 4) {
    const pos = (h % 24) + 1; // 1-indexed
    if (!positions.includes(pos)) {
      positions.push(pos);
    }
    // Mix the hash so we get different positions
    h = (h * 0x01000193 + 0x9e3779b9) >>> 0;
  }
  return positions.sort((a, b) => a - b);
}

export default function RecoveryScreen() {
  const auth = useAuth();
  const { t } = useI18n();
  const [copied, copy] = useCopyFeedback(2000);
  const [kitCopied, kitCopy] = useCopyFeedback(2000);
  const [verifyWords, setVerifyWords] = createSignal(["", "", "", ""]);
  const [showExamples, setShowExamples] = createSignal(false);
  const [kitAck, setKitAck] = createSignal(false);
  const [finalCheck, setFinalCheck] = createSignal(false);

  const phrase = () => auth.recoveryPhrase();
  const kit = () => auth.kitPhrase();
  const phraseWords = createMemo(() => phrase().split(/\s+/).filter(Boolean));
  const positions = createMemo(() => pickVerificationPositions(phrase()));

  const allVerified = createMemo(() => {
    const words = phraseWords();
    const inputs = verifyWords();
    return positions().every((pos, i) => {
      const expected = words[pos - 1] || "";
      const got = (inputs[i] || "").trim().toLowerCase();
      return expected.length > 0 && got === expected.toLowerCase();
    });
  });

  const handleCopy = async () => {
    await copy(phrase());
  };

  const handleDownload = async (format) => {
    try {
      // D1/D77: dialog AND file write both run Rust-side. The webview passes
      // the phrase + the localized sheet strings — it never holds a
      // filesystem path, and no arbitrary-path write command exists anymore.
      // All formats (txt, md, pdf) render in baluard-core; the file lands 0600.
      // Returns false on cancel.
      const saved = await invoke("save_recovery_phrase", {
        format,
        title: t("recovery.title"),
        warning: t("recovery.sheetWarning"),
        phrase: phrase(),
      });
      if (saved) toastSuccess(t("recovery.downloadSuccess"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  };

  const canFinish = createMemo(() => allVerified() && (kit() === "" || kitAck()));

  const handleKitDownload = async (format) => {
    try {
      // Same Rust-side sheet writer as the vault phrase; the kit gets its
      // own title/warning so the printed page says what it is.
      const saved = await invoke("save_recovery_phrase", {
        format,
        title: t("recovery.kitSheetTitle"),
        warning: t("recovery.kitSheetWarning"),
        phrase: kit(),
        fileStem: "baluard-family-kit",
      });
      if (saved) toastSuccess(t("recovery.downloadSuccess"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  };

  const handleConfirm = (e) => {
    e.preventDefault();
    if (!canFinish()) return;
    setFinalCheck(true);
  };

  const finishAfterFinalCheck = () => {
    setFinalCheck(false);
    // Zero recovery phrase from memory, transition to setup wizard
    auth.setRecoveryPhrase("");
    auth.setKitPhrase("");
    auth.setStatus("setup");
  };

  const updateWord = (i, val) => {
    const next = [...verifyWords()];
    next[i] = val;
    setVerifyWords(next);
  };

  return (
    <div class="h-full bg-radial from-[var(--color-detail)] to-[var(--color-bg)] relative overflow-y-auto py-8">
      <ThemeToggleFloating />
      <div class="flex items-center justify-center min-h-full px-4">
      <div class="w-full max-w-lg p-8 rounded-2xl bg-[var(--color-sidebar)] border border-[var(--color-border)] shadow-2xl relative overflow-hidden transition-all-fast">

        <div class="text-center mb-6">
          <div class="w-16 h-16 mx-auto mb-4 rounded-2xl bg-gradient-to-tr from-emerald-600 to-teal-500 flex items-center justify-center shadow-lg">
            <IconNote class="w-8 h-8 text-white" />
          </div>
          <h1 class="text-2xl font-bold tracking-tight text-[var(--color-text)]">{t("recovery.title")}</h1>
          <p class="text-sm text-red-400 mt-2 font-semibold">{t("recovery.warning")}</p>
        </div>

        {/* WHY: explain why this matters with concrete examples */}
        <div class="mb-5 p-4 rounded-xl box-warning border">
          <p class="text-sm font-semibold text-warning-title mb-2">{t("recovery.whyTitle")}</p>
          <p class="text-xs text-[var(--color-muted)] leading-relaxed mb-2">
            {t("recovery.whyBody")}
          </p>
          <button
            type="button"
            onClick={() => setShowExamples(!showExamples())}
            class="text-xs font-semibold btn-warning-link underline cursor-pointer"
          >
            {showExamples() ? t("recovery.hideExamples") : t("recovery.showExamples")}
          </button>
          <Show when={showExamples()}>
            <ul class="text-xs text-[var(--color-muted)] mt-2 space-y-1 list-disc list-inside">
              <li>{t("recovery.example1")}</li>
              <li>{t("recovery.example2")}</li>
              <li>{t("recovery.example3")}</li>
              <li>{t("recovery.example4")}</li>
            </ul>
          </Show>
        </div>

        {/* The phrase itself */}
        <div class="relative group px-10 py-5 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] font-mono text-sm leading-relaxed text-[var(--color-text)] break-words select-all mb-4 text-center shadow-inner">
          {phrase()}
          <button
            onClick={handleCopy}
            class="absolute top-2 right-2 p-1.5 rounded-lg bg-[var(--color-sidebar)] border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-detail)] transition-all cursor-pointer shadow-sm flex items-center gap-1 text-xs"
            title={t("common.copy")}
          >
            <Show when={copied()} fallback={
              <IconCopy class="w-4 h-4" />
            }>
              <span class="copy-feedback"><IconCheck class="w-4 h-4 text-[var(--color-primary-strong)]" /></span>
            </Show>
          </button>
        </div>

        <p class="text-xs text-[var(--color-muted)] text-center mb-5">
          {t("recovery.writeItDown")}
        </p>

        <div class="flex gap-3 mb-2">
          <button
            type="button"
            onClick={() => handleDownload("txt")}
            class="flex-1 flex items-center justify-center gap-2 py-2.5 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)] text-sm font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
          >
            <IconDownload class="w-4 h-4" />
            {t("recovery.downloadTxt")}
          </button>
          <button
            type="button"
            onClick={() => handleDownload("pdf")}
            class="flex-1 flex items-center justify-center gap-2 py-2.5 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)] text-sm font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
          >
            <IconDownload class="w-4 h-4" />
            {t("recovery.downloadPdf")}
          </button>
          <button
            type="button"
            onClick={() => handleDownload("md")}
            class="flex-1 flex items-center justify-center gap-2 py-2.5 rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)] text-sm font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
          >
            <IconDownload class="w-4 h-4" />
            {t("recovery.downloadMd")}
          </button>
        </div>
        <p class="text-xs text-[var(--color-muted)] text-center mb-5">{t("recovery.fileRisk")}</p>

        {/* Family vaults: the Space Recovery Kit phrase, shown once. It
            unlocks the vault when every admin device is gone, so it is
            acknowledged like the vault phrase before continuing. */}
        <Show when={kit() !== ""}>
          <div class="mb-5 p-4 rounded-xl border border-amber-500/30 bg-amber-500/5">
            <h2 class="text-sm font-bold text-[var(--color-text)] mb-1">{t("recovery.kitTitle")}</h2>
            <p class="text-xs text-[var(--color-muted)] mb-3">{t("recovery.kitBody")}</p>
            <div class="relative group px-8 py-4 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] font-mono text-sm leading-relaxed text-[var(--color-text)] break-words select-all mb-3 text-center">
              {kit()}
              <button
                type="button"
                onClick={() => kitCopy(kit())}
                class="absolute top-2 right-2 p-1.5 rounded-lg bg-[var(--color-sidebar)] border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] transition-all cursor-pointer"
                title={t("common.copy")}
              >
                <Show when={kitCopied()} fallback={<IconCopy class="w-4 h-4" />}>
                  <span class="copy-feedback"><IconCheck class="w-4 h-4 text-[var(--color-primary-strong)]" /></span>
                </Show>
              </button>
            </div>
            <div class="flex gap-3 mb-3">
              <button
                type="button"
                onClick={() => handleKitDownload("txt")}
                class="flex-1 flex items-center justify-center gap-2 py-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-xs font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
              >
                <IconDownload class="w-3.5 h-3.5" />
                {t("recovery.downloadTxt")}
              </button>
              <button
                type="button"
                onClick={() => handleKitDownload("pdf")}
                class="flex-1 flex items-center justify-center gap-2 py-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-xs font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
              >
                <IconDownload class="w-3.5 h-3.5" />
                {t("recovery.downloadPdf")}
              </button>
              <button
                type="button"
                onClick={() => handleKitDownload("md")}
                class="flex-1 flex items-center justify-center gap-2 py-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-xs font-medium text-[var(--color-text)] hover:border-[var(--color-primary)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
              >
                <IconDownload class="w-3.5 h-3.5" />
                {t("recovery.downloadMd")}
              </button>
            </div>
            <label class="flex items-start gap-2 text-xs text-[var(--color-text)] cursor-pointer">
              <input
                type="checkbox"
                checked={kitAck()}
                onChange={(e) => setKitAck(e.currentTarget.checked)}
                class="mt-0.5 accent-[var(--color-primary)]"
              />
              <span>{t("recovery.kitSavedAck")}</span>
            </label>
          </div>
        </Show>

        {/* Verification: re-enter 4 random words */}
        <form onSubmit={handleConfirm} class="space-y-4">
          <fieldset>
            <legend class="text-sm font-semibold text-[var(--color-text)] mb-3">
              {t("recovery.verifyTitle")}
            </legend>
            <div class="grid grid-cols-2 gap-3">
              <For each={positions()}>
                {(pos, i) => (
                  <label class="block">
                    <span class="block text-xs font-medium text-[var(--color-muted)] mb-1">
                      {t("recovery.wordN", { n: pos })}
                    </span>
                    <input
                      type="text"
                      autocomplete="off"
                      spellcheck={false}
                      autocapitalize="off"
                      autocorrect="off"
                      value={verifyWords()[i()]}
                      onInput={e => updateWord(i(), e.target.value)}
                      class="w-full px-3 py-2.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] font-mono text-sm outline-none focus:border-[var(--color-primary)] transition-all"
                      placeholder="—"
                    />
                  </label>
                )}
              </For>
            </div>
          </fieldset>

          <Show when={allVerified()}>
            <div class="flex items-center gap-2 text-sm text-[var(--color-primary-strong)] font-semibold">
              <IconCheck class="w-4 h-4" />
              {t("recovery.verified")}
            </div>
          </Show>

          <button
            type="submit"
            disabled={!canFinish()}
            class={["w-full py-3.5 rounded-xl font-semibold transition-all shadow-lg", {
              "bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] cursor-pointer": canFinish(),
              "bg-[var(--color-border)] text-[var(--color-muted)] cursor-not-allowed": !canFinish(),
            }]}
          >
            {canFinish() ? t("recovery.confirm") : t("recovery.confirmDisabled")}
          </button>
        </form>
      </div>
      </div>
      <FinalPhraseCheckDialog
        open={finalCheck()}
        onDecline={() => setFinalCheck(false)}
        onConfirm={finishAfterFinalCheck}
      />
    </div>
  );
}
