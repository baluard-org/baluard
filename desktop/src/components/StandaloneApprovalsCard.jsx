import { createSignal, For, onSettled, Show } from "solid-js";
import { useI18n } from "../i18n/index.jsx";
import { daemon } from "../lib/daemon.js";
import { sanitizeError } from "../lib/utils.js";
import { toastError, toastSuccess } from "../context/toastSignal.js";

function ApprovalSection(props) {
  const { t } = useI18n();
  const [code, setCode] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  async function handleApprove(e) {
    e.preventDefault();
    if (busy() || !code().trim() || !password()) return;
    setBusy(true);
    try {
      await daemon(props.approveAction, {
        code: code().trim(),
        password: password(),
      });
      setCode("");
      setPassword("");
      toastSuccess(t(props.approvedKey));
      await props.onRefresh();
    } catch (err) {
      toastError(sanitizeError(err?.message || t(props.failedKey)));
    } finally {
      setBusy(false);
    }
  }

  async function handleDeny(target) {
    if (busy() || !target) return;
    setBusy(true);
    try {
      await daemon(props.denyAction, {
        req_id: target.req_id,
        epoch: target.epoch,
      });
      await props.onRefresh();
    } catch (err) {
      toastError(sanitizeError(err?.message || t(props.failedKey)));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class={`p-3 rounded-xl border space-y-2.5 ${props.borderClass}`}>
      <div class="flex items-center justify-between gap-2">
        <div class={`text-xs font-semibold ${props.titleClass}`}>
          {t(props.titleKey, { n: props.requests.length })}
        </div>
        <button
          type="button"
          onClick={() => void props.onRefresh()}
          disabled={busy()}
          class="text-[11px] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
        >
          {t("standaloneApproval.checkNow")}
        </button>
      </div>
      <p class="text-[11px] text-[var(--color-muted)]">{t(props.hintKey)}</p>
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
          autocomplete="off"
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
          <Show when={props.requests.length === 1}>
            <button
              type="button"
              onClick={() => void handleDeny(props.requests[0])}
              disabled={busy()}
              class="px-2.5 py-1.5 text-xs rounded-lg border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
            >
              {t("standaloneApproval.deny")}
            </button>
          </Show>
        </div>
        <Show when={props.requests.length > 1}>
          <div class="flex flex-wrap gap-1.5">
            <For each={props.requests}>
              {(req, idx) => (
                <button
                  type="button"
                  onClick={() => void handleDeny(req)}
                  disabled={busy()}
                  class="px-2 py-1 text-[11px] rounded-md border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer"
                >
                  {t("standaloneApproval.deny")} #{idx() + 1} ({(req.req_id || "").slice(0, 6)})
                </button>
              )}
            </For>
          </div>
        </Show>
      </form>
    </div>
  );
}

// Pending standalone browser access requests (ADR 0119) and persistent
// device enrollment requests (ADR 0120).
export default function StandaloneApprovalsCard() {
  const [standaloneRequests, setStandaloneRequests] = createSignal([]);
  const [canApproveStandalone, setCanApproveStandalone] = createSignal(false);
  const [enrollRequests, setEnrollRequests] = createSignal([]);
  const [canApproveEnroll, setCanApproveEnroll] = createSignal(false);

  async function refresh() {
    try {
      const [saRaw, enRaw] = await Promise.allSettled([
        daemon("vault.standalone_requests", "{}"),
        daemon("vault.enroll_requests", "{}"),
      ]);
      if (saRaw.status === "fulfilled") {
        const data = JSON.parse(saRaw.value || "{}");
        setCanApproveStandalone(Boolean(data.can_approve));
        setStandaloneRequests(Array.isArray(data.requests) ? data.requests : []);
      }
      if (enRaw.status === "fulfilled") {
        const data = JSON.parse(enRaw.value || "{}");
        setCanApproveEnroll(Boolean(data.can_approve));
        setEnrollRequests(Array.isArray(data.requests) ? data.requests : []);
      }
    } catch {
      // Advisory poll: ignore offline or locked errors.
    }
  }

  onSettled(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 30_000);
    return () => clearInterval(timer);
  });

  return (
    <div class="space-y-2.5">
      <Show when={canApproveEnroll() && enrollRequests().length > 0}>
        <ApprovalSection
          requests={enrollRequests()}
          approveAction="vault.approve_enroll"
          denyAction="vault.deny_enroll"
          titleKey="deviceApproval.title"
          hintKey="deviceApproval.hint"
          approvedKey="deviceApproval.approved"
          failedKey="deviceApproval.failed"
          borderClass="border-red-500/40 bg-red-950/20"
          titleClass="text-red-200"
          onRefresh={refresh}
        />
      </Show>
      <Show when={canApproveStandalone() && standaloneRequests().length > 0}>
        <ApprovalSection
          requests={standaloneRequests()}
          approveAction="vault.approve_standalone"
          denyAction="vault.deny_standalone"
          titleKey="standaloneApproval.title"
          hintKey="standaloneApproval.hint"
          approvedKey="standaloneApproval.approved"
          failedKey="standaloneApproval.failed"
          borderClass="border-amber-500/40 bg-amber-950/20"
          titleClass="text-amber-200"
          onRefresh={refresh}
        />
      </Show>
    </div>
  );
}
