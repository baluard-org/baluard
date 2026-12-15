import { createSignal, Show } from "solid-js";
import { IconEye, IconEyeOff, IconCopy, IconCheck } from "./Icon.jsx";
import { CARD_ROW } from "../lib/helpers.js";
import ColorizedText from "./ColorizedText.jsx";
import { useCopyFeedback } from "../lib/useCopyFeedback.js";
import { useI18n } from "../i18n/index.jsx";

export default function CopyableField(props) {
  const { t } = useI18n();
  const [copied, copy] = useCopyFeedback();

  async function handleCopy() {
    await copy(props.copyValue ?? (props.value || ""));
  }

  return (
    <div class={CARD_ROW}>
      <div class="min-w-0 flex-1">
        <label class="text-[10px] text-[var(--color-muted)] block uppercase tracking-wider font-extrabold">{props.label}</label>
        <Show when={props.isPassword} fallback={
          <div class="text-sm text-[var(--color-text)] font-semibold truncate mt-0.5 select-all font-mono">{props.value || "\u2014"}</div>
        }>
          <div class="text-sm font-mono text-[var(--color-text)] tracking-widest mt-0.5 select-all truncate">
            <Show when={props.showPassword} fallback={"\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022"}>
              <ColorizedText text={props.value} />
            </Show>
          </div>
        </Show>
      </div>
      <div class="flex items-center gap-1 shrink-0 ml-2">
        <Show when={props.isPassword}>
          <button
            onClick={props.onToggleShow}
            class="inline-flex items-center justify-center p-2 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer"
            title={props.showPassword ? t("common.hide") : t("common.show")}
          >
            <Show when={props.showPassword} fallback={
              <IconEye class="w-5 h-5" />
            }>
              <IconEyeOff class="w-5 h-5" />
            </Show>
          </button>
        </Show>
        <button
          onClick={handleCopy}
          class="inline-flex items-center justify-center p-2 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] transition-colors cursor-pointer"
          title={t("common.copy")}
        >
          <Show when={copied()} fallback={
            <IconCopy class="w-5 h-5" />
          }>
            <span class="copy-feedback">
              <IconCheck class="w-5 h-5 text-[var(--color-primary-strong)]" />
            </span>
          </Show>
        </button>
      </div>
    </div>
  );
}
