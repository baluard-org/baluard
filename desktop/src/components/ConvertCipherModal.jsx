import { createSignal, For, Show } from "solid-js";
import { useI18n } from "../i18n/index.jsx";
import ConfirmModal from "./ConfirmModal.jsx";

// Entry types the daemon converts into (ADR 0125). SSH keys and signing
// keys are absent on purpose: an empty-key target is useless.
const CONVERT_TARGETS = [
  "secureNote",
  "card",
  "identity",
  "bankAccount",
  "driversLicense",
  "passport",
  "login",
];

// Convert-to picker. Confirm hands the chosen type to props.onConvert; the
// caller owns the daemon call and closes the dialog on success.
export default function ConvertCipherModal(props) {
  const { t } = useI18n();
  const [target, setTarget] = createSignal(null);
  const [busy, setBusy] = createSignal(false);
  const targets = () => CONVERT_TARGETS.filter((k) => k !== props.cipher?.type);

  return (
    <ConfirmModal
      show={props.show}
      idPrefix="convert"
      title={t("convert.title")}
      body={t("convert.intro")}
      confirmLabel={busy() ? t("convert.working") : t("convert.confirm")}
      confirmDisabled={!target() || busy()}
      onConfirm={async () => {
        const chosen = target();
        if (!chosen) return;
        setBusy(true);
        try {
          await props.onConvert?.(chosen);
        } finally {
          setBusy(false);
          setTarget(null);
        }
      }}
      onClose={() => {
        setTarget(null);
        props.onClose?.();
      }}
    >
      <div class="mb-4">
        <p class="text-[10px] font-bold uppercase tracking-wide text-[var(--color-muted)] mb-1.5 font-mono">
          {t("convert.targetLabel")}
        </p>
        <fieldset class="space-y-1.5 border-0 p-0 m-0" aria-label={t("convert.targetLabel")}>
          <For each={targets()}>
            {(k) => (
              <button
                type="button"
                aria-pressed={target() === k}
                data-testid={`convert-target-${k}`}
                onClick={() => setTarget(k)}
                class={`w-full text-left px-3 py-2 rounded-xl border text-sm font-bold transition-all cursor-pointer active:scale-[0.99] ${
                  target() === k
                    ? "bg-[var(--color-primary)] text-[var(--color-primary-text)] border-transparent"
                    : "bg-[var(--color-bg)] text-[var(--color-text)] border-[var(--color-border)] hover:bg-[var(--color-card)]"
                }`}
              >
                {t(`types.${k}`)}
              </button>
            )}
          </For>
        </fieldset>
      </div>
      <Show when={props.cipher?.type === "login"}>
        <p class="text-xs text-[var(--color-muted)] leading-relaxed">
          {t("convert.extensionNote")}
        </p>
      </Show>
    </ConfirmModal>
  );
}
