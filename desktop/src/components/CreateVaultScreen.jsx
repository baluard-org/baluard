import { createSignal, createMemo, Show, onSettled } from "solid-js";
import { useAuth } from "../context/AuthContext.jsx";
import { useI18n } from "../i18n/index.jsx";
import { suggestSlug, normalizeSlug, validateSlug } from "../lib/slug.js";
import { toastWarning } from "../context/toastSignal.js";
import { IconPencil, IconCheck, IconBaluardLogo } from "./Icon.jsx";
import ThemeToggleFloating from "./ThemeToggleFloating.jsx";

const AVAILABLE_LOCALES = [
  { code: "en", label: "English" },
  { code: "es", label: "Español" },
  { code: "pt", label: "Português" },
  { code: "fr", label: "Français" },
];

function detectOsLocale() {
  try {
    const lang = navigator.language?.split("-")[0];
    if (lang === "en" || lang === "es" || lang === "pt" || lang === "fr") return lang;
  } catch {}
  return "en";
}

export default function CreateVaultScreen() {
  const auth = useAuth();
  const { t, locale, setLocale } = useI18n();

  const [vaultName, setVaultName] = createSignal("");
  const [confirmPassword, setConfirmPassword] = createSignal("");
  const [customSlug, setCustomSlug] = createSignal("");
  const [editingSlug, setEditingSlug] = createSignal(false);
  const [purpose, setPurpose] = createSignal("personal");

  // Auto-detect OS locale on first mount (before user has a saved preference)
  onSettled(() => {
    const stored = localStorage.getItem("baluard-locale");
    if (!stored) {
      const detected = detectOsLocale();
      if (detected !== locale()) setLocale(detected);
    }
  });

  // Slug: follows the name unless the user edits it manually.
  const suggestedSlug = createMemo(() => suggestSlug(vaultName()));
  const activeSlug = createMemo(() => editingSlug() ? customSlug() : suggestedSlug());
  const slugError = createMemo(() => validateSlug(activeSlug()));

  const handleLangChange = (e) => {
    const code = e.target.value;
    if (code !== locale()) setLocale(code);
  };

  const handleEditToggle = () => {
    if (!editingSlug()) {
      // Seed the editable field with the current suggestion.
      setCustomSlug(suggestedSlug());
      setEditingSlug(true);
    } else {
      setEditingSlug(false);
      setCustomSlug("");
    }
  };

  const handleSlugInput = (e) => {
    const cleaned = normalizeSlug(e.target.value);
    setCustomSlug(cleaned);
    e.target.value = cleaned;
  };

  const canSubmit = createMemo(() => vaultName().trim().length > 0 && !slugError());

  const handleSubmit = (e) => {
    e.preventDefault();
    if (auth.status() === "creating" || !canSubmit()) return;
    if (confirmPassword().length < 8) { toastWarning(t("create.errorMinLength")); return; }
    if (confirmPassword() !== auth.createPassword()) { toastWarning(t("create.errorMismatch")); return; }
    auth.createVault(t, { slug: activeSlug(), name: vaultName().trim(), family: purpose() === "family" });
  };

  return (
    // See LoginScreen: the toggle must sit outside the flex scroller.
    <div class="relative h-full">
      <ThemeToggleFloating />
    <div class="create-vault-screen flex justify-center h-full overflow-y-auto bg-radial from-[var(--color-detail)] to-[var(--color-bg)] px-4 py-8 relative">
      <div class="create-vault-screen__card w-full max-w-md my-auto p-8 rounded-2xl bg-[var(--color-sidebar)] border border-[var(--color-border)] shadow-2xl relative overflow-hidden transition-all-fast">

        <div class="create-vault-screen__header text-center mb-8">
          <div class="create-vault-screen__logo-container w-24 h-24 mx-auto mb-4 flex items-center justify-center">
            <IconBaluardLogo class="w-24 h-24 object-contain logo-shadow" />
          </div>
          <h1 class="text-2xl font-bold tracking-tight text-[var(--color-text)]">{t("create.title")}</h1>
          <p class="text-sm text-[var(--color-muted)] mt-1">{t("create.subtitle")}</p>
        </div>

        <form onSubmit={handleSubmit} class="create-vault-screen__form space-y-4">
          <div class="flex items-center justify-between gap-3">
            <label for="create-lang-select" class="text-xs font-medium text-[var(--color-muted)]">
              {t("create.languageLabel")}
            </label>
            <select
              id="create-lang-select"
              value={locale()}
              onChange={handleLangChange}
              class="create-vault-screen__lang-select px-3 py-2 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-sm text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all cursor-pointer"
            >
              {AVAILABLE_LOCALES.map(l => (
                <option value={l.code}>{l.label}</option>
              ))}
            </select>
          </div>
          <div>
            <input
              id="create-vault-name"
              type="text"
              autocomplete="off"
              placeholder={t("create.namePlaceholder")}
              onInput={e => setVaultName(e.target.value)}
              class="create-vault-screen__input w-full px-4 py-3 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
            />
            <Show when={slugError()}>
              <div class="text-[11px] text-red-400 px-1 mt-1">{slugError()}</div>
            </Show>
          </div>

          {/* Who is this vault for: the purpose drives defaults (a family
              vault enables sharing, minors, and the recovery kit). */}
          <div>
            <div class="text-[11px] font-semibold text-[var(--color-muted)] px-1 mb-1.5">{t("create.purposeTitle")}</div>
            <div class="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setPurpose("personal")}
                class={`text-left px-3 py-2.5 rounded-xl border transition-all cursor-pointer ${purpose() === "personal" ? "border-[var(--color-primary)] bg-[var(--color-primary)]/10" : "border-[var(--color-border)] bg-[var(--color-bg)] hover:border-[var(--color-primary)]/50"}`}
              >
                <div class="text-sm font-semibold text-[var(--color-text)]">{t("create.purposePersonal")}</div>
                <div class="text-[11px] text-[var(--color-muted)] mt-0.5">{t("create.purposePersonalDesc")}</div>
              </button>
              <button
                type="button"
                onClick={() => setPurpose("family")}
                class={`text-left px-3 py-2.5 rounded-xl border transition-all cursor-pointer ${purpose() === "family" ? "border-[var(--color-primary)] bg-[var(--color-primary)]/10" : "border-[var(--color-border)] bg-[var(--color-bg)] hover:border-[var(--color-primary)]/50"}`}
              >
                <div class="text-sm font-semibold text-[var(--color-text)]">{t("create.purposeFamily")}</div>
                <div class="text-[11px] text-[var(--color-muted)] mt-0.5">{t("create.purposeFamilyDesc")}</div>
              </button>
            </div>
          </div>

          <div>
            <input
              id="create-password"
              data-create-password
              type="password"
              autocomplete="new-password"
              autocorrect="off"
              autocapitalize="off"
              spellcheck="false"
              placeholder={t("create.passwordPlaceholder")}
              onInput={e => auth.setCreatePassword(e.target.value)}
              class="create-vault-screen__input w-full px-4 py-3 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
            />
            <Show when={auth.createPassword().length > 0 && auth.createPassword().length < 8}>
              <div class="text-[11px] text-amber-400 px-1 mt-1">{t("create.passwordHint")}</div>
            </Show>
          </div>
          <div>
            <input
              id="create-confirm"
              type="password"
              autocomplete="new-password"
              autocorrect="off"
              autocapitalize="off"
              spellcheck="false"
              placeholder={t("create.confirmPlaceholder")}
              onInput={(e) => setConfirmPassword(e.target.value)}
              class="create-vault-screen__input w-full px-4 py-3 rounded-xl bg-[var(--color-bg)] border border-[var(--color-border)] text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
            />
            <Show when={confirmPassword().length > 0 && confirmPassword() !== auth.createPassword()}>
              <div class="text-[11px] text-red-400 px-1 mt-1">{t("create.errorMismatch")}</div>
            </Show>
          </div>
          <details class="create-vault-screen__advanced rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)]/50">
            <summary class="px-3.5 py-2.5 text-xs font-medium text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer select-none list-none flex items-center justify-between">
              <span>{t("create.advancedOptions")}</span>
              <span class="text-[10px] opacity-70">+</span>
            </summary>
            <div class="px-3.5 pb-3 pt-1">
              <div class="flex items-center gap-1.5">
                <span class="text-[11px] text-[var(--color-muted)] shrink-0">{t("create.slugLabel")}:</span>
                <div class="min-w-0 flex-1">
                  <Show when={!editingSlug()} fallback={
                    <input
                      type="text"
                      value={customSlug()}
                      onInput={handleSlugInput}
                      class="w-full bg-transparent text-[11px] font-mono text-[var(--color-text)] outline-none border-b border-[var(--color-border)]"
                    />
                  }>
                    <div class="text-[11px] font-mono text-[var(--color-muted)] truncate">{activeSlug()}</div>
                  </Show>
                </div>
                <button
                  type="button"
                  onClick={handleEditToggle}
                  title={editingSlug() ? t("create.slugDone") : t("create.slugEdit")}
                  class="shrink-0 p-1 rounded-md text-[var(--color-muted)] hover:text-[var(--color-primary-strong)] transition-all cursor-pointer"
                >
                  <Show when={!editingSlug()} fallback={<IconCheck class="w-3.5 h-3.5" />}>
                    <IconPencil class="w-3.5 h-3.5" />
                  </Show>
                </button>
              </div>
            </div>
          </details>
          <button
            type="submit"
            disabled={auth.status() === "creating" || !canSubmit()}
            class="create-vault-screen__submit-btn w-full py-3.5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] font-semibold transition-all shadow-lg active:scale-[0.99] disabled:opacity-50 cursor-pointer"
          >
            {auth.status() === "creating" ? t("create.creating") : t("create.submit")}
          </button>
        </form>

        <div class="mt-6 text-center border-t border-[var(--color-border)] pt-4">
          <button
            type="button"
            onClick={() => {
              // The typed master password must not survive the screen.
              auth.setCreatePassword("");
              auth.setStatus(auth.activeVault() ? "locked" : "welcome");
            }}
            class="create-vault-screen__back-btn text-sm font-medium text-[var(--color-muted)] hover:text-[var(--color-text)] transition-colors cursor-pointer"
          >
            {auth.activeVault() ? t("create.alreadyHaveVault") : t("create.backToWelcome")}
          </button>
        </div>
      </div>
    </div>
    </div>
  );
}
