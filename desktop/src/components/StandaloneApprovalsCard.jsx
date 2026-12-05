import { createSignal, onSettled, Show } from "solid-js";
import { useI18n } from "../i18n/index.jsx";
import { daemon } from "../lib/daemon.js";
import { sanitizeError } from "../lib/utils.js";
import { toastError, toastSuccess } from "../context/toastSignal.js";

// Pending standalone browser access requests (ADR 0119). Polls
// refs/notes/baluard-msgs via the daemon and requires both the
// 8-character verification code from the browser and master-password
// confirmation before sealing an ephemeral Root Key grant.
export default function StandaloneApprovalsCard() {
  const { t } = useI18n();
  const [requests, setRequests] = createSignal([]);
  const [canApprove, setCanApprove] = createSignal(false);
  const [code, setCode] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  async function refresh() {
    try {
      const raw = await daemon("vault.standalone_requests", "{}");
      const data = JSON.parse(raw || "{}");
      setCanApprove(Boolean(data.can_approve));
      setRequests(Array.isArray(data.requests) ? data.requests : []);
    } catch {
      // Advisory poll: ignore offline or locked errors.
    }
  }

  onSettled(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(timer);
  });

  async function handleApprove(e) {
    e.preventDefault();
    if (busy() || !code().trim() || !password()) return;
    setBusy(true);
    try {
      await daemon("vault.approve_standalone", {
        code: code().trim(),
        password: password(),
      });
      setCode("");
      setPassword("");
      toastSuccess(t("standaloneApproval.approved"));
      await refresh();
    } catch (err) {
      toastError(sanitizeError(err?.message || t("standaloneApproval.failed")));
    } finally {
      setBusy(false);
    }
  }

  async function handleDenyNewest() {
    const first = requests()[0];
    if (busy() || !first) return;
    setBusy(true);
    try {
      await daemon("vault.deny_standalone", {
        req_id: first.req_id,
        epoch: first.epoch,
      });
      await refresh();
    } catch (err) {
      toastError(sanitizeError(err?.message || t("standaloneApproval.failed")));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Show when={canApprove() && requests().length > 0}>
      <div class="p-3 rounded-xl border border-amber-500/40 bg-amber-950/20 space-y-2.5">
        <div class="flex items-center justify-between gap-2">
          <div class="text-xs font-semibold text-amber-200">
            {t("standaloneApproval.title", { n: requests().length })}
          </div>
          <button
            type="button"
            onClick={() => void refresh()}
            disabled={busy()}
            class="text-[11px] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
          >
            {t("standaloneApproval.checkNow")}
          </button>
        </div>
        <p class="text-[11px] text-[var(--color-muted)]">
          {t("standaloneApproval.hint")}
        </p>
        <form onSubmit={handleApprove} class="space-y-2">
          <input
            type="text"
            value={code()}
            onInput={(e) => setCode(e.currentTarget.value)}
            placeholder={t("standaloneApproval.codePlaceholder")}
            autocomplete="off"
            class="w-full px-2.5 py-1.5 text-xs rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text)] font-mono tracking-wider uppercase"
          />
          <input
            type="password"
            value={password()}
            onInput={(e) => setPassword(e.currentTarget.value)}
            placeholder={t("standaloneApproval.passwordPlaceholder")}
            autocomplete="current-password"
            class="w-full px-2.5 py-1.5 text-xs rounded-lg border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-text)]"
          />
          <div class="flex items-center gap-2">
            <button
              type="submit"
              disabled={busy() || !code().trim() || !password()}
              class="flex-1 px-2.5 py-1.5 text-xs font-medium rounded-lg bg-[var(--color-primary)] text-[var(--color-sidebar)] disabled:opacity-50 cursor-pointer"
            >
              {t("standaloneApproval.approve")}
            </button>
            <button
              type="button"
              onClick={() => void handleDenyNewest()}
              disabled={busy()}
              class="px-2.5 py-1.5 text-xs rounded-lg border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
            >
              {t("standaloneApproval.deny")}
            </button>
          </div>
        </form>
      </div>
    </Show>
  );
}
