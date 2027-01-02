import { createSignal, Show, onSettled } from "solid-js";
import { useI18n } from "../i18n/index.jsx";
import { daemon } from "../lib/daemon.js";
import { Button, Input, Toggle } from "./Primitives.jsx";

function parseJsonReply(raw) {
  if (!raw) return null;
  if (typeof raw === "string") return JSON.parse(raw);
  return raw;
}

export default function AuditSettingsSection() {
  const { t } = useI18n();
  const [loaded, setLoaded] = createSignal(false);
  const [busy, setBusy] = createSignal(false);
  const [configured, setConfigured] = createSignal(false);
  const [enabled, setEnabled] = createSignal(false);
  const [queuedEvents, setQueuedEvents] = createSignal(0);
  const [endpointUrl, setEndpointUrl] = createSignal("");
  const [orgId, setOrgId] = createSignal("");
  const [actorId, setActorId] = createSignal("");
  const [deviceId, setDeviceId] = createSignal("");
  const [batchSize, setBatchSize] = createSignal("100");
  const [flushIntervalSecs, setFlushIntervalSecs] = createSignal("60");
  const [feedback, setFeedback] = createSignal(null);

  function applyStatus(status) {
    if (!status) return;
    setConfigured(Boolean(status.configured));
    setEnabled(Boolean(status.enabled));
    setQueuedEvents(Number(status.queued_events ?? 0));
    if (status.config) {
      setEndpointUrl(status.config.endpoint_url ?? "");
      setOrgId(status.config.org_id ?? "");
      setActorId(status.config.actor_id ?? "");
      setDeviceId(status.config.device_id ?? "");
      setBatchSize(String(status.config.batch_size ?? 100));
      setFlushIntervalSecs(String(status.config.flush_interval_secs ?? 60));
    } else {
      setEndpointUrl("");
      setOrgId("");
      setActorId("");
      setDeviceId("");
      setBatchSize("100");
      setFlushIntervalSecs("60");
    }
  }

  async function refresh() {
    try {
      const reply = parseJsonReply(await daemon("audit.config.get"));
      applyStatus(reply);
    } catch (err) {
      setFeedback({ type: "error", text: String(err?.message || err) });
    } finally {
      setLoaded(true);
    }
  }

  onSettled(() => {
    refresh();
  });

  async function save() {
    const url = endpointUrl().trim();
    const org = orgId().trim();
    const actor = actorId().trim();
    const device = deviceId().trim();
    if (!url || !org || !actor || !device) {
      setFeedback({ type: "error", text: t("audit.missingFields") });
      return;
    }
    const parsedBatch = Math.min(100, Math.max(1, Number.parseInt(batchSize(), 10) || 100));
    const parsedInterval = Math.max(0, Number.parseInt(flushIntervalSecs(), 10) || 60);
    setBusy(true);
    setFeedback(null);
    try {
      const reply = parseJsonReply(
        await daemon("audit.config.set", {
          endpoint_url: url,
          org_id: org,
          actor_id: actor,
          device_id: device,
          enabled: enabled(),
          batch_size: parsedBatch,
          flush_interval_secs: parsedInterval,
        }),
      );
      applyStatus(reply);
      setFeedback({ type: "ok", text: t("audit.saved") });
    } catch (err) {
      setFeedback({ type: "error", text: String(err?.message || err) });
    } finally {
      setBusy(false);
    }
  }

  async function clearConfig() {
    setBusy(true);
    setFeedback(null);
    try {
      const reply = parseJsonReply(await daemon("audit.config.set", "null"));
      applyStatus(reply);
      setFeedback({ type: "ok", text: t("audit.cleared") });
    } catch (err) {
      setFeedback({ type: "error", text: String(err?.message || err) });
    } finally {
      setBusy(false);
    }
  }

  async function flushNow() {
    setBusy(true);
    setFeedback(null);
    try {
      const reply = parseJsonReply(await daemon("audit.flush"));
      setQueuedEvents(Number(reply?.queued_events ?? 0));
      if (reply?.status === "flushed") {
        setFeedback({
          type: "ok",
          text: t("audit.flushed", {
            accepted: reply.accepted ?? 0,
            duplicate: reply.duplicate ?? 0,
            rejected: reply.rejected ?? 0,
            queued: reply.queued_events ?? 0,
          }),
        });
      } else if (reply?.status === "empty") {
        setFeedback({ type: "ok", text: t("audit.flushEmpty") });
      } else if (reply?.status === "disabled") {
        setFeedback({ type: "ok", text: t("audit.flushDisabled") });
      } else {
        setFeedback({
          type: "error",
          text: t("audit.flushDeferred", {
            reason: reply?.reason ?? "unknown",
            queued: reply?.queued_events ?? 0,
          }),
        });
      }
    } catch (err) {
      setFeedback({ type: "error", text: String(err?.message || err) });
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      class="space-y-3 border-t border-[var(--color-border)] pt-4 mt-6"
      data-testid="audit-settings"
    >
      <div class="flex items-start justify-between gap-2">
        <div>
          <h3 class="text-xs font-bold text-[var(--color-text)]">{t("audit.title")}</h3>
          <p class="text-[11px] text-[var(--color-muted)] mt-0.5">{t("audit.desc")}</p>
        </div>
        <Show when={loaded()}>
          <span
            data-testid="audit-status-badge"
            class="text-[10px] font-semibold px-2 py-0.5 rounded-full border border-[var(--color-border)] text-[var(--color-muted)] shrink-0"
          >
            {configured() ? t("audit.statusConfigured") : t("audit.statusNotConfigured")}
          </span>
        </Show>
      </div>

      <div class="p-3 bg-[var(--color-bg)] border border-[var(--color-border)] rounded-xl">
        <Toggle
          data-testid="audit-enabled"
          label={t("audit.enabled")}
          description={t("audit.enabledDesc")}
          checked={enabled}
          disabled={busy()}
          onChange={(e) => setEnabled(e.currentTarget.checked)}
        />
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
        <label class="space-y-1 sm:col-span-2">
          <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.endpointUrl")}</span>
          <Input
            data-testid="audit-endpoint-url"
            value={endpointUrl()}
            onInput={(e) => setEndpointUrl(e.target.value)}
            placeholder={t("audit.endpointPlaceholder")}
            disabled={busy()}
          />
        </label>
        <label class="space-y-1">
          <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.orgId")}</span>
          <Input
            data-testid="audit-org-id"
            value={orgId()}
            onInput={(e) => setOrgId(e.target.value)}
            placeholder={t("audit.orgPlaceholder")}
            disabled={busy()}
          />
        </label>
        <label class="space-y-1">
          <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.actorId")}</span>
          <Input
            data-testid="audit-actor-id"
            value={actorId()}
            onInput={(e) => setActorId(e.target.value)}
            placeholder={t("audit.actorPlaceholder")}
            disabled={busy()}
          />
        </label>
        <label class="space-y-1">
          <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.deviceId")}</span>
          <Input
            data-testid="audit-device-id"
            value={deviceId()}
            onInput={(e) => setDeviceId(e.target.value)}
            placeholder={t("audit.devicePlaceholder")}
            disabled={busy()}
          />
        </label>
        <div class="grid grid-cols-2 gap-2">
          <label class="space-y-1">
            <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.batchSize")}</span>
            <Input
              data-testid="audit-batch-size"
              value={batchSize()}
              onInput={(e) => setBatchSize(e.target.value)}
              disabled={busy()}
            />
          </label>
          <label class="space-y-1">
            <span class="text-[11px] font-semibold text-[var(--color-muted)]">{t("audit.flushInterval")}</span>
            <Input
              data-testid="audit-flush-interval"
              value={flushIntervalSecs()}
              onInput={(e) => setFlushIntervalSecs(e.target.value)}
              disabled={busy()}
            />
          </label>
        </div>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button data-testid="audit-save" variant="primary" disabled={busy()} onClick={save}>
          {t("audit.save")}
        </Button>
        <Button data-testid="audit-flush" disabled={busy() || !configured()} onClick={flushNow}>
          {t("audit.flush")}
        </Button>
        <Button data-testid="audit-clear" disabled={busy() || !configured()} onClick={clearConfig}>
          {t("audit.clear")}
        </Button>
        <span class="text-[11px] text-[var(--color-muted)] ml-auto tabular-nums" data-testid="audit-queued">
          {t("audit.queuedCount", { count: queuedEvents() })}
        </span>
      </div>

      <Show when={feedback()}>
        <div
          role="status"
          aria-live="polite"
          data-testid="audit-feedback"
          class={`rounded-lg border px-3 py-2 text-xs font-semibold ${
            feedback().type === "error"
              ? "bg-red-500/10 border-red-500/30 text-red-400"
              : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
          }`}
        >
          {feedback().text}
        </div>
      </Show>
    </section>
  );
}
