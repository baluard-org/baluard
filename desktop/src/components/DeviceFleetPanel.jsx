import { IconMonitor } from "./Icon.jsx";
import { createSignal, onSettled, Show, For } from "solid-js";
import { useVault } from "../context/VaultContext.jsx";
import { useI18n } from "../i18n/index.jsx";
import ConfirmModal from "./ConfirmModal.jsx";
import { daemon } from "../lib/daemon.js";
import { toastError } from "../context/toastSignal.js";
import { sanitizeError } from "../lib/utils.js";

export default function DeviceFleetPanel() {
  const vault = useVault();
  const { t } = useI18n();

  // Seal state is per-device local (device-privkey.json is sync-ignored),
  // so this badge can only ever describe THIS machine. A failure here is
  // decorative-only: the fleet list renders without it.
  const [chipGuarded, setChipGuarded] = createSignal(false);
  onSettled(() => {
    void vault.refreshDeviceFleet?.();
    void daemon("vault.hw_status")
      .then((raw) => { if (JSON.parse(raw)?.seal === "v2-hw") setChipGuarded(true); })
      .catch(() => {});
  });

  const fleet = () => vault.deviceFleet() || [];
  const pqFleet = () => vault.pqFleet?.() || null;

  function getStatusBadge(lastPush) {
    if (!lastPush) return { label: t("devices.statusUnknown"), color: "bg-slate-700", textColor: "text-slate-200" };
    const diff = Date.now() - new Date(lastPush).getTime();
    const days = diff / (1000 * 60 * 60 * 24);
    if (days < 7) return { label: t("devices.statusActive"), color: "bg-emerald-900", textColor: "text-emerald-200" };
    if (days < 30) return { label: t("devices.statusIdle"), color: "bg-yellow-900", textColor: "text-yellow-200" };
    if (days < 90) return { label: t("devices.statusStale"), color: "bg-orange-900", textColor: "text-orange-200" };
    return { label: t("devices.statusDormant"), color: "bg-red-900", textColor: "text-red-200" };
  }

  const [revokeAsk, setRevokeAsk] = createSignal(null);
  const [upgradeAsk, setUpgradeAsk] = createSignal(false);
  const [upgradeBusy, setUpgradeBusy] = createSignal(false);
  const [upgradeDoneNotice, setUpgradeDoneNotice] = createSignal(null);

  async function completePqUpgrade() {
    if (upgradeBusy()) return;
    setUpgradeAsk(false);
    setUpgradeBusy(true);
    try {
      const raw = await daemon(
        "vault.pq_rotate_epoch",
        JSON.stringify({ exclude_classic_devices: true })
      );
      const report = JSON.parse(raw || "{}");
      setUpgradeDoneNotice({
        excluded: Array.isArray(report.excluded_device_ids) ? report.excluded_device_ids.length : 0,
      });
      await vault.refreshDeviceFleet?.();
    } catch (e) {
      toastError(sanitizeError(e, t));
    } finally {
      setUpgradeBusy(false);
    }
  }

  async function revokeDevice() {
    const ask = revokeAsk();
    if (!ask) return;
    const { deviceId, deviceName } = ask;
    setRevokeAsk(null);
    try {
      await daemon("device.revoke", deviceId);
      vault.setRevokeWarning({ name: deviceName });
      // Refresh fleet to reflect revocation
      vault.refreshDeviceFleet();
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  return (
    <div class="flex-1 overflow-y-auto p-8 space-y-6">
      <h2 class="text-xl font-extrabold text-[var(--color-text)]">{t("devices.title")}</h2>
      <p class="text-xs text-[var(--color-muted)]">{t("devices.subtitle")}</p>

      <Show when={upgradeDoneNotice()}>
        <div class="p-4 rounded-xl bg-emerald-950/30 border border-emerald-900/40 space-y-2">
          <h4 class="text-xs font-bold text-emerald-300 uppercase tracking-wider">{t("devices.pqUpgradeDoneTitle")}</h4>
          <p class="text-xs text-emerald-200 leading-relaxed">{t("devices.pqUpgradeDoneDesc")}</p>
          <button
            onClick={() => setUpgradeDoneNotice(null)}
            class="text-xs font-bold text-emerald-300 underline cursor-pointer"
          >
            {t("devices.pqUpgradeDoneAck")}
          </button>
        </div>
      </Show>

      <Show when={pqFleet() && !pqFleet().all_hybrid}>
        <div class={`p-4 rounded-xl border space-y-2 ${pqFleet().grace_expired ? "bg-amber-950/30 border-amber-800/40" : "bg-[var(--color-card)] border-[var(--color-border)]"}`}>
          <h4 class={`text-xs font-bold uppercase tracking-wider ${pqFleet().grace_expired ? "text-amber-300" : "text-[var(--color-text)]"}`}>
            {pqFleet().grace_expired ? t("devices.pqGraceExpiredTitle") : t("devices.pqGraceActiveTitle")}
          </h4>
          <p class="text-xs text-[var(--color-muted)] leading-relaxed">
            {pqFleet().grace_expired
              ? t("devices.pqGraceExpiredDesc", { count: String((pqFleet().classic_device_ids || []).length) })
              : t("devices.pqGraceActiveDesc", { count: String((pqFleet().classic_device_ids || []).length) })}
          </p>
          <Show when={vault.canCompletePqUpgrade?.() && !fleet().find((d) => d.id === vault.selfDeviceId() && d.needs_pq_update)}>
            <button
              disabled={upgradeBusy()}
              onClick={() => setUpgradeAsk(true)}
              class="px-3 py-1.5 rounded-lg text-xs font-bold bg-amber-600 text-white hover:opacity-90 transition-all cursor-pointer disabled:opacity-50"
            >
              {t("devices.pqFinishUpgrade")}
            </button>
          </Show>
        </div>
      </Show>

      <Show when={vault.revokeWarning()}>
        <div class="p-4 rounded-xl bg-red-950/30 border border-red-900/30 space-y-3">
          <h4 class="text-xs font-bold text-red-400 uppercase tracking-wider">{t("devices.revokedTitle")}</h4>
          <p class="text-xs text-red-300 leading-relaxed">
            {t("devices.revokedDesc", { name: vault.revokeWarning().name })}
          </p>
          <ol class="text-xs text-red-300 list-decimal list-inside space-y-1">
            <li>{t("devices.revokeStep1")}</li>
            <li>{t("devices.revokeStep2")}</li>
            <li>{t("devices.revokeStep3")}</li>
          </ol>
          <label class="flex items-center gap-2 mt-3 cursor-pointer">
            <input type="checkbox" onChange={(e) => { if (e.target.checked) vault.setRevokeWarning(null); }} class="accent-red-500" />
            <span class="text-xs text-red-300">{t("devices.revokeRotatedLabel")}</span>
          </label>
        </div>
      </Show>

      <Show when={fleet().length === 0}>
        <div class="text-center py-12 text-[var(--color-muted)]">
          <p class="text-sm">{t("devices.emptyTitle")}</p>
          <p class="text-xs mt-2">{t("devices.emptySubtitle")}</p>
        </div>
      </Show>

      <div class="space-y-3">
        <For each={fleet()}>
          {(device) => {
            const badge = getStatusBadge(device.last_push);
            return (
              <div class="p-4 rounded-xl bg-[var(--color-card)] border border-[var(--color-border)] hover:border-[var(--color-primary)] transition-all space-y-3">
                <div class="flex items-center justify-between">
                  <div class="flex items-center gap-3">
                    <div class="w-10 h-10 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] flex items-center justify-center">
                      <IconMonitor class="w-5 h-5 text-[var(--color-primary-strong)]" />
                    </div>
                    <div>
                      <p class="text-sm font-bold text-[var(--color-text)]">{device.name} <Show when={device.id === vault.selfDeviceId()}><span class="text-[10px] font-normal text-[var(--color-primary-strong)] bg-[var(--color-primary)]/10 px-1.5 py-0.5 rounded-md ml-1">{t("devices.thisDevice")}</span></Show></p>
                      <p class="text-xs text-[var(--color-muted)] font-mono">{device.id?.substring(0, 8)}...</p>
                    </div>
                  </div>
                  <div class="flex items-center gap-2">
                    <Show when={device.id === vault.selfDeviceId() && chipGuarded()}>
                      <span data-testid="chip-guard-badge" class="px-2 py-1 rounded-lg text-xs font-bold bg-emerald-900 text-emerald-200">{t("devices.chipGuarded")}</span>
                    </Show>
                    <Show when={device.needs_pq_update}>
                      <span class="px-2 py-1 rounded-lg text-xs font-bold bg-amber-900 text-amber-200">{t("devices.needsUpdate")}</span>
                    </Show>
                    <span class={`px-2 py-1 rounded-lg text-xs font-bold ${badge.color} ${badge.textColor}`}>{badge.label}</span>
                  </div>
                </div>
                <div class="grid grid-cols-3 gap-3 text-xs">
                  <div>
                    <p class="text-[var(--color-muted)]">{t("devices.lastSync")}</p>
                    <p class="text-[var(--color-text)] font-medium">{device.last_push ? new Date(device.last_push).toLocaleDateString() : t("devices.never")}</p>
                  </div>

                </div>
                <div class="flex justify-end pt-1">
                  <Show when={vault.selfDeviceId() && device.id !== vault.selfDeviceId()}>
                    <button
                      onClick={() => setRevokeAsk({ deviceId: device.id, deviceName: device.name })}
                      class="px-3 py-1.5 rounded-lg text-xs font-bold bg-red-950/20 text-red-400 border border-red-900/30 hover:bg-red-950/40 transition-all cursor-pointer"
                    >
                      {t("devices.revoke")}
                    </button>
                  </Show>
                </div>
              </div>
            );
          }}
        </For>
      </div>
    
      <ConfirmModal
        show={!!revokeAsk()}
        idPrefix="device-revoke"
        title={t("devices.revoke")}
        body={t("devices.revokeConfirm", { name: revokeAsk()?.deviceName ?? "" })}
        confirmLabel={t("devices.revoke")}
        confirmClass="bg-red-600 text-white hover:opacity-90"
        onConfirm={() => void revokeDevice()}
        onClose={() => setRevokeAsk(null)}
      />
      <ConfirmModal
        show={upgradeAsk()}
        idPrefix="pq-upgrade"
        title={t("devices.pqFinishUpgrade")}
        body={t("devices.pqFinishUpgradeConfirm", { count: String((pqFleet()?.classic_device_ids || []).length) })}
        confirmLabel={t("devices.pqFinishUpgrade")}
        confirmClass="bg-amber-600 text-white hover:opacity-90"
        onConfirm={() => void completePqUpgrade()}
        onClose={() => setUpgradeAsk(false)}
      />
</div>
  );
}
