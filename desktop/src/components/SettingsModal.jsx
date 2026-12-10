import { createSignal, createEffect, Show, For } from "solid-js";
import { Transition } from "../lib/transition";
import { useVault } from "../context/VaultContext.jsx";
import { useAuth } from "../context/AuthContext.jsx";
import { theme, setTheme } from "../context/themeSignal.js";
import { useI18n } from "../i18n/index.jsx";
import { daemon, getDesktopPrefs, setRunInBackground, setCloseToTray, setStartHidden, getRenderState, setCompatibleRendering, setAllowScreenshots, relayHostStart, relayHostStop, relayHostStatus } from "../lib/daemon.js";
import { isEnabled as autostartEnabled, enable as autostartEnable, disable as autostartDisable } from "@tauri-apps/plugin-autostart";
import ConfirmModal from "./ConfirmModal.jsx";
import { sanitizeError, generatePassphrase } from "../lib/utils.js";
import { copyToClipboard } from "../lib/clipboard.js";
import { invoke } from "@tauri-apps/api/core";
import { toastError, toastSuccess, toastWarning } from "../context/toastSignal.js";
import { buildImportPayload } from "../lib/payload.js";
import { VAULT_TIMEOUT_PRESETS, normalizeVaultTimeout } from "../lib/vaultTimeout.js";
import { biometryAvailable } from "../lib/biometry.js";
import { IconX, IconMoon, IconSunFull, IconDownload, IconMonitor, IconRefresh, IconPencil, IconCopy, IconCog, IconShield, IconUsers, IconSwitch, IconLinkSimple, IconSpinner, IconCheck, IconAlert, IconKey, IconBot, IconGlobe, IconHandshake } from "./Icon.jsx";
import IconInfo from "./IconInfo.jsx";
import FocusTrap from "./FocusTrap.jsx";
import UpdateSettingsRow from "./UpdateSettingsRow.jsx";
import AgentSettingsRow from "./AgentSettingsRow.jsx";
import McpPairingsSection from "./McpPairingsSection.jsx";
import DeviceFleetPanel from "./DeviceFleetPanel.jsx";
import SyncTab from "./SyncTab.jsx";
import PeopleTab from "./PeopleTab.jsx";
import SpaceTab from "./SpaceTab.jsx";
import CollectionsTab from "./CollectionsTab.jsx";
import GroupsTab from "./GroupsTab.jsx";
import ContactsTab from "./ContactsTab.jsx";
import OutboxesTab from "./OutboxesTab.jsx";
import BridgeTab from "./BridgeTab.jsx";
import RecoveryPhraseCard from "./RecoveryPhraseCard.jsx";
import LegacyTab from "./LegacyTab.jsx";
import AboutTab from "./AboutTab.jsx";

function SubTabBar(props) {
  function handleKeyDown(e, index) {
    const tabs = props.tabs;
    if (!tabs || tabs.length === 0) return;
    let nextIndex = null;
    if (e.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
    else if (e.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
    else if (e.key === "Home") nextIndex = 0;
    else if (e.key === "End") nextIndex = tabs.length - 1;
    if (nextIndex === null) return;
    e.preventDefault();
    const nextTab = tabs[nextIndex];
    props.onChange(nextTab.id);
    e.currentTarget.parentElement
      ?.querySelector(`[data-testid="settings-tab-${nextTab.id}"]`)
      ?.focus();
  }

  return (
    <div
      role="tablist"
      aria-label={props.label}
      class="flex flex-wrap items-center gap-1.5 pb-3 border-b border-[var(--color-border)]"
    >
      <For each={props.tabs}>
        {(tab, index) => (
          <button
            type="button"
            id={`settings-subtab-${tab.id}`}
            role="tab"
            aria-selected={props.active === tab.id ? "true" : "false"}
            aria-controls={`settings-tabpanel-${tab.id}`}
            tabIndex={props.active === tab.id ? 0 : -1}
            data-testid={`settings-tab-${tab.id}`}
            onClick={() => props.onChange(tab.id)}
            onKeyDown={(e) => handleKeyDown(e, index())}
            class={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
              props.active === tab.id
                ? "bg-[var(--color-primary)] text-[var(--color-primary-text)]"
                : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)]"
            }`}
          >
            {tab.label}
          </button>
        )}
      </For>
    </div>
  );
}

function TabButton(props) {
  const Icon = props.icon;
  return (
    <button
      onClick={() => props.setActiveTab(props.id)}
      data-testid={`settings-tab-${props.id}`}
      aria-current={props.active === props.id ? "page" : undefined}
      class={`w-full flex items-center gap-3 px-3 py-2.5 text-xs font-semibold rounded-lg transition-colors text-left whitespace-nowrap cursor-pointer ${
        props.active === props.id
          ? "bg-[var(--color-primary)] text-[var(--color-primary-text)]"
          : "text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)]"
      }`}
    >
      <Icon class="w-4 h-4 shrink-0" />
      <span>{props.label}</span>
    </button>
  );
}

function DataFeedbackBanner(props) {
  const isError = () => props.feedback?.type === "error";
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid={props.testId}
      class={`motion-fade flex items-center gap-2.5 p-3 rounded-xl border text-xs font-semibold ${
        isError()
          ? "bg-red-500/10 border-red-500/30 text-red-400 animate-shake"
          : "bg-emerald-500/10 border-emerald-500/30 text-emerald-400"
      }`}
    >
      <Show
        when={!isError()}
        fallback={<IconAlert class="w-4 h-4 shrink-0" />}
      >
        <span class="copy-feedback shrink-0">
          <IconCheck class="w-4 h-4" />
        </span>
      </Show>
      <span>{props.feedback?.text}</span>
    </div>
  );
}

export default function SettingsModal() {
  const vault = useVault();
  const auth = useAuth();
  const { t } = useI18n();
  let dialogRef;
  let contentRef;
  let modalBodyRef;

  // Animate modal dimensions on tab switch for native-feeling fluid resizing.
  function animateModalResize() {
    const el = modalBodyRef;
    if (!el) return;
    const oldHeight = el.offsetHeight;
    const oldWidth = el.offsetWidth;

    requestAnimationFrame(() => {
      const newHeight = el.offsetHeight;
      const newWidth = el.offsetWidth;

      if (oldHeight !== newHeight || oldWidth !== newWidth) {
        el.classList.add("motion-window-morph");
        el.style.height = `${oldHeight}px`;
        el.style.width = `${oldWidth}px`;
        el.style.transition = "none";

        // Force reflow
        void el.offsetHeight;

        el.style.transition = "";
        el.style.height = `${newHeight}px`;
        el.style.width = `${newWidth}px`;

        setTimeout(() => {
          if (el) {
            el.style.height = "";
            el.style.width = "";
            el.style.transition = "";
            el.classList.remove("motion-window-morph");
          }
        }, 260);
      }
    });
  }

  function handleTabChange(id) {
    if (id === activeTab()) return;
    setActiveTab(id);
    animateModalResize();
  }
  const [activeTab, setActiveTab] = createSignal("general"); // "general" or "data"
  const [sharedVaultTab, setSharedVaultTab] = createSignal("people");
  const [directSharingTab, setDirectSharingTab] = createSignal("contacts");

  function handleSharedVaultTabChange(id) {
    if (id === sharedVaultTab()) return;
    setSharedVaultTab(id);
    animateModalResize();
  }

  function handleDirectSharingTabChange(id) {
    if (id === directSharingTab()) return;
    setDirectSharingTab(id);
    animateModalResize();
  }
  
  // Auto-lock state (vault timeout policy token)
  const [timeoutToken, setTimeoutToken] = createSignal("15m");
  const [saved, setSaved] = createSignal(false);

  // Biometric state
  const [biometricEnabled, setBiometricEnabled] = createSignal(false);
  // Audit C3: true when reading the stored password requires a
  // user-presence prompt (macOS). False on Linux/Windows keyring backends.
  const [biometricReadGated, setBiometricReadGated] = createSignal(true);
  const [biometricAvailable, setBiometricAvailable] = createSignal(false);
  // Install command for a missing system keyring (Linux Secret Service):
  // shown as text next to the "unsupported" badge; the user runs it.
  const [biometricInstallHint, setBiometricInstallHint] = createSignal(null);
  const [biometricPassword, setBiometricPassword] = createSignal("");
  const [showBiometricInput, setShowBiometricInput] = createSignal(false);

  // Session PIN state (in-memory KEK escrow; Linux / no-Windows-Hello path)
  const [pinEnabled, setPinEnabled] = createSignal(false);
  const [showPinSetup, setShowPinSetup] = createSignal(false);
  const [pinPassword, setPinPassword] = createSignal("");
  const [pinValue, setPinValue] = createSignal("");
  const [pinConfirm, setPinConfirm] = createSignal("");

  async function loadPinStatus() {
    try {
      const s = JSON.parse(await daemon("vault.pin_status"));
      setPinEnabled(!!s.enabled);
    } catch { setPinEnabled(false); }
  }

  // Favicon state
  const [fetchFavicons, setFetchFavicons] = createSignal(false);
  const [sshAgent, setSshAgent] = createSignal(false);
  const [sshAgentAutoApprove, setSshAgentAutoApprove] = createSignal(false);

  // Run-in-background (app-global: keep running in the tray after close).
  // Lives in the Tauri layer, not the daemon — pre-unlock client preference.
  const [runInBackground, setRunInBackgroundSignal] = createSignal(true);

  // macOS toggle (nested under run-in-background): close also hides the
  // Dock icon. Frontend renders it only on macOS; the backend stores it
  // app-global like its parent pref.
  const isMac = navigator.userAgent.includes("Mac");
  // Not setCloseToTray: that name is the Tauri command imported above; a
  // same-name signal once shadowed it and the toggle silently stopped persisting.
  const [closeToTray, setCloseToTraySignal] = createSignal(false);
  const [startHidden, setStartHiddenSignal] = createSignal(false);
  const [allowScreenshots, setAllowScreenshotsSignal] = createSignal(false);
  const [launchAtLogin, setLaunchAtLoginSignal] = createSignal(false);
  // Tether relay host: null = off, otherwise the listening address.
  const [relayAddr, setRelayAddr] = createSignal(null);
  // Honor X-Forwarded-For behind a reverse proxy; takes effect on start.
  const [relayTrustProxy, setRelayTrustProxy] = createSignal(false);

  // Linux compatible rendering (WebKitGTK workaround). Setting cycles
  // automatic → on → off → automatic; `active` mirrors what the backend
  // decided for THIS launch (auto heuristics included); `recovery` marks a
  // session enabled by the crash-recovery heuristic.
  const [isLinux, setIsLinux] = createSignal(false);
  const [renderSetting, setRenderSetting] = createSignal(null); // null | true | false
  const [renderActive, setRenderActive] = createSignal(false);
  const [renderRecovery, setRenderRecovery] = createSignal(false);

  // Import/Export state
  const [importing, setImporting] = createSignal(false);
  const [importSource, setImportSource] = createSignal("");
  const [exporting, setExporting] = createSignal(false);
  const [importFeedback, setImportFeedback] = createSignal(null);
  const [exportFeedback, setExportFeedback] = createSignal(null);

  // Sync profile to VaultContext when settings modal closes
  let wasSettingsOpen = false;
  createEffect(
    () => vault.showSettingsModal(),
    (isOpen) => {
      if (isOpen) wasSettingsOpen = true;
      if (wasSettingsOpen && !isOpen) {
        wasSettingsOpen = false;
        // A close that is not the Cancel button must still scrub the
        // credential prompts.
        setBiometricPassword("");
        setPinPassword("");
        setPinValue("");
        setPinConfirm("");
        vault.refreshProfile();
      }
    },
  );

  // Profile state
  const [displayName, setDisplayName] = createSignal("");
  const [avatarB64, setAvatarB64] = createSignal("");
  const [avatarExt, setAvatarExt] = createSignal("png");

  // Encrypted backup (docs/adr/0099-encrypted-backup.md §7): one passphrase
  // dialog serving both directions. The default is a generated 6-word
  // passphrase; the master password is NEVER offered (§7: a second dialog
  // asking for it is the phishing shape the product forbids).
  const [backupMode, setBackupMode] = createSignal(null); // null | "export" | "import"
  const [backupPw, setBackupPw] = createSignal("");
  const [backupPwConfirm, setBackupPwConfirm] = createSignal("");
  const [backupPwSaved, setBackupPwSaved] = createSignal(false);
  const [backupBusy, setBackupBusy] = createSignal(false);
  let backupDialogRef;

  // Device security chip (progressive enhancement): the card renders
  // only when the probe reports a usable chip; devices without one see
  // nothing (docs/adr/0097-hardware-backed-keys.md §2).
  const HW_KEY_COPY = {
    "settings.hwTitle": "settings.hwKeyTitle",
    "settings.hwOn": "settings.hwKeyOn",
    "settings.hwOff": "settings.hwKeyOff",
    "settings.hwEnableTitle": "settings.hwKeyEnableTitle",
    "settings.hwEnableBody": "settings.hwKeyEnableBody",
    "settings.hwDisableTitle": "settings.hwKeyDisableTitle",
    "settings.hwEnabledToast": "settings.hwKeyEnabledToast",
    "settings.hwDisabledToast": "settings.hwKeyDisabledToast",
  };
  const hwUsesKey = () => hwStatus()?.backend === "fido2";
  const hwText = (key) => t(hwUsesKey() ? (HW_KEY_COPY[key] || key) : key);
  const [hwStatus, setHwStatus] = createSignal(null);
  const [hwBusy, setHwBusy] = createSignal(false);
  const [hwConfirm, setHwConfirm] = createSignal(null); // "enable" | "disable" | null
  // Arming the seal demands an explicit phrase acknowledgment: the enable
  // dialog's copy names the phrase as the rescue, and the checkbox makes
  // claiming it a deliberate act instead of a skimmed paragraph.
  const [hwPhraseAck, setHwPhraseAck] = createSignal(false);
  // The touch panel is dismissed with its cancel button while the daemon
  // request keeps waiting on the physical tap; the completion toast still
  // fires when the key answers (or times out) later.
  const [hwTouchHidden, setHwTouchHidden] = createSignal(false);
  const [healthBusy, setHealthBusy] = createSignal(false);
  const [healthOpen, setHealthOpen] = createSignal(false);
  const [healthReport, setHealthReport] = createSignal(null);
  let healthDialogRef;

  const HEALTH_REASON_KEYS = {
    short: "settings.healthRShort",
    common: "settings.healthRCommon",
    same_char: "settings.healthRSameChar",
    sequential: "settings.healthRSequential",
    weak: "settings.healthRWeak",
    old: "settings.healthROld",
    reused: "settings.healthRReused",
  };
  // Core attaches a machine kind and a number so the GUI can localize;
  // anything else falls back to the raw English reason.
  const healthReason = (f) => {
    const key = HEALTH_REASON_KEYS[f.kind];
    return key ? t(key, { n: f.n ?? 0 }) : f.reason;
  };

  async function runHealthCheck() {
    setHealthBusy(true);
    try {
      const report = JSON.parse(await daemon("vault.health"));
      setHealthReport(report);
      setHealthOpen(true);
    } catch (e) {
      toastError(sanitizeError(e, t));
    } finally {
      setHealthBusy(false);
    }
  }

  async function loadHwStatus(force = false) {
    if (hwBusy() && !force) return;
    try {
      setHwStatus(JSON.parse(await daemon("vault.hw_status")));
    } catch {
      setHwStatus({ capable: false });
    }
  }

  async function hwToggle() {
    const mode = hwConfirm();
    setHwConfirm(null);
    if (!mode) return;
    // Downgrading the seal demands the master password: the session token
    // alone must not let a compromised webview weaken the seal.
    if (mode === "disable" || mode === "consent-off") {
      window.__baluardReprompt?.show((pw) => runHwToggle(mode, pw));
      return;
    }
    await runHwToggle(mode);
  }

  async function runHwToggle(mode, sealPassword) {
    setHwBusy(true);
    setHwTouchHidden(false);
    try {
      if (mode === "enable") {
        const res = JSON.parse(await daemon("vault.hw_enable", { consent: false }));
        // An unknown-vendor key works but the user must know it was not
        // proven Yubico-made (the plan's allow-with-copy policy).
        if (res.attestation === "unknown-vendor") {
          toastWarning(t("settings.hwAttestUnknownToast"));
        } else {
          toastSuccess(hwText("settings.hwEnabledToast"));
        }
      } else if (mode === "disable") {
        await daemon("vault.hw_disable", sealPassword);
        toastSuccess(hwText("settings.hwDisabledToast"));
      } else {
        // "consent-on" | "consent-off": re-key between the silent and
        // per-use-confirmation chip keys.
        await daemon(
          "vault.hw_set_consent",
          mode === "consent-on"
            ? { consent: true }
            : { consent: false, master_password: sealPassword },
        );
        toastSuccess(
          t(mode === "consent-on" ? "settings.hwConsentOnToast" : "settings.hwConsentOffToast"),
        );
      }
      await loadHwStatus(true);
    } catch (e) {
      toastError(sanitizeError(e, t));
    } finally {
      setHwBusy(false);
    }
  }

  // A tap key (FIDO security key) makes the pending enable/disable wait
  // for a physical touch: true when the sealed backend taps, or when
  // every capable backend taps (the enable will land on one of them).
  const hwTapExpected = () => {
    const s = hwStatus();
    if (!s) return false;
    if (s.enabled && s.backend) {
      const sealed = (s.backends || []).find((b) => b.backend === s.backend);
      if (sealed) return sealed.interaction === "per-use";
    }
    const capable = (s.backends || []).filter((b) => b.capable);
    return capable.length > 0 && capable.every((b) => b.interaction === "per-use");
  };

  function openBackupPass(mode) {
    // Export prefills a generated passphrase; import expects the one the
    // user saved when they made the backup — never a fresh random value.
    setBackupPw(mode === "export" ? generatePassphrase(6, "-") : "");
    setBackupPwConfirm("");
    setBackupPwSaved(false);
    setBackupBusy(false);
    setBackupMode(mode);
    setTimeout(() => backupDialogRef?.querySelector("input")?.focus(), 0);
  }

  // Every dismissal path (cancel, backdrop, Escape, post-action) scrubs the
  // dialog state so a stale passphrase or ack never survives a re-open.
  function closeBackupPass() {
    setBackupMode(null);
    setBackupPw("");
    setBackupPwConfirm("");
    setBackupPwSaved(false);
    setBackupBusy(false);
  }

  const formats = [
    { id: "baluard-encrypted", label: t("settings.backupImportOption") },
    { id: "baluard", label: t("settings.formatBaluard") },
    { id: "bw-json", label: t("settings.formatBwJson") },
    { id: "bw-csv", label: t("settings.formatBwCsv") },
    { id: "chrome-csv", label: t("settings.formatChromeCsv") },
    { id: "firefox-csv", label: t("settings.formatFirefoxCsv") },
    { id: "lastpass-csv", label: t("settings.formatLastpassCsv") },
    { id: "1password-1pux", label: t("settings.format1password1pux") },
    { id: "1password-csv", label: t("settings.format1passwordCsv") },
    { id: "keepass-xml", label: t("settings.formatKeePassXml") },
  ];

  // Hot-plug poll. The effect's RETURNED cleanup disposes per run and on
  // unmount, so closing the settings stops probing and no interval
  // survives the modal.
  createEffect(
    () => vault.showSettingsModal(),
    (isOpen) => {
      if (!isOpen) return;
      loadSettings();
      setImportSource("");
      setImportFeedback(null);
      setExportFeedback(null);
      loadHwStatus();
      // Hot-plug: a security key can be inserted while the settings
      // are open; re-probe so the guard card appears without a reopen.
      const hwPoll = setInterval(loadHwStatus, 4000);
      return () => clearInterval(hwPoll);
    },
  );

  async function loadSettings() {
    try {
      // Load auto lock
      const data = JSON.parse(await daemon("settings.get"));
      setTimeoutToken(normalizeVaultTimeout(data.vault_timeout));
      // Favicon setting (default: disabled — opt-in for privacy)
      setFetchFavicons(data.fetch_favicons === true);
      // SSH agent switches. The policy is device-local: it says what
      // THIS machine may do with the vault's keys, so it never arrives
      // through the synced settings. A failed read leaves the switches
      // off and never blocks the rest of the settings.
      try {
        const policy = JSON.parse(await daemon("agent.policy.get"));
        setSshAgent(policy.enabled === true);
        setSshAgentAutoApprove(policy.auto_approve === true);
      } catch {
        setSshAgent(false);
        setSshAgentAutoApprove(false);
      }

      // Load biometric status. Single daemon fetch also carries install_hint
      // when the system keyring is missing (Linux), so the UI can print the fix.
      const available = await biometryAvailable();
      let enabled = false;
      let installHint = null;
      try {
        const status = JSON.parse(await daemon("vault.biometric_status"));
        if (available) {
          enabled = status.enabled;
          setBiometricReadGated(status.read_gated !== false);
        } else if (!status.available) {
          installHint = status.install_hint || null;
        }
      } catch {}
      setBiometricInstallHint(installHint);
      setBiometricAvailable(available);
      setBiometricEnabled(enabled);
      await loadPinStatus();

      // Run-in-background pref is app-global (Tauri layer), separate from
      // daemon vault settings. Load failures fall back to on (default).
      try {
        const prefs = await getDesktopPrefs();
        setRunInBackgroundSignal(prefs.run_in_background !== false);
        setCloseToTraySignal(!!prefs.close_to_tray);
        setStartHiddenSignal(!!prefs.start_hidden);
        setAllowScreenshotsSignal(!!prefs.allow_screenshots);
      } catch {}

      // OS autostart registration is the source of truth for launch-at-login
      // (registry key / LaunchAgent / XDG .desktop file), not a pref file.
      try {
        setLaunchAtLoginSignal(await autostartEnabled());
      } catch {}

      // Relay host lives in the Tauri layer, so it survives modal reloads.
      try {
        const addr = await relayHostStatus();
        setRelayAddr(addr || null);
      } catch {}

      // Linux compatible rendering state (also Tauri layer). One call fills
      // platform flag, current decision, and the user setting.
      try {
        const rs = await getRenderState();
        setIsLinux(rs.linux);
        setRenderActive(!!rs.active);
        setRenderRecovery(!!rs.recovery);
        setRenderSetting(rs.setting ?? null);
      } catch {}

      // Load profile
      setDisplayName(data.display_name || "");
      setAvatarExt(data.avatar_ext || "png");
    } catch (e) {}

    // Load avatar separately (binary)
    try {
      const b64 = await daemon("vault.avatar.get");
      setAvatarB64(b64 || "");
    } catch (e) {
      if (import.meta.env.DEV) console.warn("loadSettings avatar:", e);
    }
  }

  async function saveAutoLock(token) {
    const prev = timeoutToken();
    const next = normalizeVaultTimeout(token);
    setTimeoutToken(next);
    try {
      await daemon("settings.set", JSON.stringify({ vault_timeout: next }));
      setSaved(true);
      setTimeout(() => setSaved(false), 1500);
    } catch (e) {
      setTimeoutToken(prev);
      toastError(sanitizeError(e, t));
    }
  }

  async function changeTheme(t) {
    setTheme(t);
    try {
      await daemon("settings.set", JSON.stringify({ theme: t }));
    } catch (e) {
      if (import.meta.env.DEV) console.error("Failed to save theme:", e);
    }
  }

  async function toggleFetchFavicons() {
    const next = !fetchFavicons();
    setFetchFavicons(next);
    try {
      await daemon("settings.set", JSON.stringify({ fetch_favicons: next }));
    } catch (e) {
      setFetchFavicons(!next);
    }
  }

  async function toggleAllowScreenshots() {
    const prev = allowScreenshots();
    setAllowScreenshotsSignal(!prev);
    try {
      await setAllowScreenshots(!prev);
    } catch (e) {
      setAllowScreenshotsSignal(prev);
      toastError(sanitizeError(e, t));
    }
  }

  // Turning the agent on, or silent signing on, is a security downgrade
  // for this device: the master password is asked for through the shared
  // reprompt, and the daemon checks it again.
  function setAgentPolicy(payload, onDone) {
    const reprompt = window.__baluardReprompt;
    if (!reprompt || !reprompt.show) {
      toastError(t("errors.unexpected"));
      return;
    }
    reprompt.show((password) => {
      (async () => {
        try {
          await daemon("agent.policy.set", JSON.stringify({ ...payload, master_password: password }));
          onDone();
        } catch (e) {
          toastError(sanitizeError(e, t));
        }
      })();
    });
  }

  async function toggleSshAgent() {
    const next = !sshAgent();
    if (!next) {
      // Turning the agent off never needs a password.
      try {
        await daemon("agent.policy.set", JSON.stringify({ enabled: false }));
        setSshAgent(false);
      } catch (e) {
        toastError(sanitizeError(e, t));
      }
      return;
    }
    setAgentPolicy({ enabled: true }, () => setSshAgent(true));
  }

  async function toggleSshAgentAutoApprove() {
    const next = !sshAgentAutoApprove();
    if (!next) {
      try {
        await daemon("agent.policy.set", JSON.stringify({ auto_approve: false }));
        setSshAgentAutoApprove(false);
      } catch (e) {
        toastError(sanitizeError(e, t));
      }
      return;
    }
    setAgentPolicy({ auto_approve: true }, () => setSshAgentAutoApprove(true));
  }

  async function toggleRunInBackground() {
    const next = !runInBackground();
    setRunInBackgroundSignal(next);
    try {
      await setRunInBackground(next);
      toastSuccess(t(next ? "settings.runInBackgroundEnabled" : "settings.runInBackgroundDisabled"));
    } catch (e) {
      setRunInBackgroundSignal(!next);
      toastError(sanitizeError(e, t));
    }
  }

  // macOS only: close also hides the Dock icon, leaving the tray as the
  // only launcher. Applies on the next close.
  async function toggleCloseToTray() {
    const next = !closeToTray();
    setCloseToTraySignal(next);
    try {
      await setCloseToTray(next);
      toastSuccess(t(next ? "settings.closeToTrayEnabled" : "settings.closeToTrayDisabled"));
    } catch (e) {
      setCloseToTraySignal(!next);
      toastError(sanitizeError(e, t));
    }
  }

  // Tether relay host (ADR 0114): phones and extensions dial this address
  // for pairing and sessions. The relay is vault-free by design.
  async function toggleRelayHost() {
    if (relayAddr()) {
      try {
        await relayHostStop();
        setRelayAddr(null);
        toastSuccess(t("settings.relayHostDisabled"));
      } catch (e) {
        toastError(sanitizeError(e, t));
      }
      return;
    }
    try {
      const addr = await relayHostStart(null, relayTrustProxy());
      setRelayAddr(addr);
      toastSuccess(t("settings.relayHostEnabled", { addr }));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  // OS-level launch-at-login: enable/disable writes the platform entry
  // (Windows registry Run key, macOS LaunchAgent, Linux XDG autostart
  // file); isEnabled reads it back, so the OS entry is the truth.
  async function toggleLaunchAtLogin() {
    const next = !launchAtLogin();
    setLaunchAtLoginSignal(next);
    try {
      if (next) {
        await autostartEnable();
      } else {
        await autostartDisable();
      }
      setLaunchAtLoginSignal(await autostartEnabled());
      toastSuccess(t(next ? "settings.launchAtLoginEnabled" : "settings.launchAtLoginDisabled"));
    } catch (e) {
      setLaunchAtLoginSignal(!next);
      toastError(sanitizeError(e, t));
    }
  }

  // Start with the window hidden in the tray (launch-at-login included).
  // Persists in desktop prefs; applies on the next launch.
  async function toggleStartHidden() {
    const next = !startHidden();
    setStartHiddenSignal(next);
    try {
      await setStartHidden(next);
      toastSuccess(t(next ? "settings.startHiddenEnabled" : "settings.startHiddenDisabled"));
    } catch (e) {
      setStartHiddenSignal(!next);
      toastError(sanitizeError(e, t));
    }
  }

  // Cycle: automatic → on → off → automatic. `null` is the automatic state;
  // Tauri maps it to Option::None backend-side. Applies after restart.
  async function cycleCompatibleRendering() {
    const order = [null, true, false];
    const prev = renderSetting();
    const next = order[(order.indexOf(prev) + 1) % order.length];
    setRenderSetting(next);
    try {
      await setCompatibleRendering(next);
      toastSuccess(t("settings.renderRestart"));
    } catch (e) {
      setRenderSetting(prev);
      toastError(sanitizeError(e, t));
    }
  }

  async function saveProfile() {
    try {
      await daemon("settings.set", JSON.stringify({
        display_name: displayName() || null,
      }));
      toastSuccess(t("settings.profileSaved"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function handleAvatarUpload(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    const ext = file.name.split(".").pop().toLowerCase();
    if (!["png", "jpg", "jpeg", "gif", "webp"].includes(ext)) {
      toastError(t("entry.unsupportedImageFormat"));
      return;
    }
    // Read, resize to 256x256 via canvas, upload
    const img = new Image();
    const url = URL.createObjectURL(file);
    img.onload = async () => {
      URL.revokeObjectURL(url);
      const size = 256;
      const canvas = document.createElement("canvas");
      canvas.width = size;
      canvas.height = size;
      const ctx = canvas.getContext("2d");
      // Center-crop to square
      const scale = Math.max(size / img.width, size / img.height);
      const sw = size / scale;
      const sh = size / scale;
      const sx = (img.width - sw) / 2;
      const sy = (img.height - sh) / 2;
      ctx.drawImage(img, sx, sy, sw, sh, 0, 0, size, size);
      const resizedExt = ext === "jpeg" ? "jpg" : ext;
      const mime = resizedExt === "png" ? "image/png" : "image/jpeg";
      const b64 = canvas.toDataURL(mime, 0.85).split(",")[1];
      try {
        await daemon("vault.avatar.set", JSON.stringify({ data: b64, ext: resizedExt }));
        setAvatarB64(b64);
        setAvatarExt(resizedExt);
        toastSuccess(t("settings.avatarSaved"));
      } catch (e) {
        toastError(sanitizeError(e, t));
      }
    };
    img.src = url;
  }

  async function removeAvatar() {
    try {
      await daemon("vault.avatar.set", JSON.stringify({ data: "", ext: "" }));
      setAvatarB64("");
      setAvatarExt("png");
      toastSuccess(t("settings.avatarRemoved"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function toggleBiometric() {
    try {
      if (biometricEnabled()) {
        await daemon("vault.biometric_disable");
        setBiometricEnabled(false);
        auth.refreshBiometric();
        toastSuccess(t("settings.quickUnlockDisabled"));
      } else {
        setShowBiometricInput(true);
      }
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function confirmBiometricEnable() {
    const password = biometricPassword();
    if (!password) return;
    try {
      // Validate password via daemon (temp handle, doesn't affect session)
      // Then store in file-based keychain (biometric read enforced at daemon level)
      const res = JSON.parse(await daemon("vault.biometric_enable", JSON.stringify({ password })));
      setBiometricEnabled(true);
      setBiometricReadGated(res.read_gated !== false);
      auth.refreshBiometric();
      setShowBiometricInput(false);
      setBiometricPassword("");
      toastSuccess(t("settings.quickUnlockEnabled"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  // ── Session PIN handlers ──
  function togglePin() {
    if (pinEnabled()) {
      disablePin();
    } else {
      setShowPinSetup(true);
    }
  }

  async function disablePin() {
    try {
      await daemon("vault.pin_disable");
      setPinEnabled(false);
      auth.refreshPin();
      toastSuccess(t("settings.pinDisabled"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function confirmPinEnable() {
    const password = pinPassword();
    const pin = pinValue();
    const confirm = pinConfirm();
    if (!password) { toastError(t("settings.pinNeedPassword")); return; }
    if (!/^\d{6}$/.test(pin)) { toastError(t("settings.pinMustBe6Digits")); return; }
    if (pin !== confirm) { toastError(t("settings.pinMismatch")); return; }
    try {
      await daemon("vault.pin_enable", JSON.stringify({ password, pin }));
      setPinEnabled(true);
      auth.refreshPin();
      setShowPinSetup(false);
      setPinPassword(""); setPinValue(""); setPinConfirm("");
      toastSuccess(t("settings.pinEnabled"));
    } catch (e) {
      toastError(sanitizeError(e, t));
    }
  }

  async function doImport(format) {
    if (format === "baluard-encrypted") {
      // Encrypted backups go through the Rust-side open dialog; the
      // container never rides the webview file input.
      openBackupPass("import");
      return;
    }
    const input = document.createElement("input");
    input.type = "file";
    input.accept = format === "1password-1pux" ? ".1pux" : ".csv,.json,.xml,.txt";
    input.onchange = async () => {
      const file = input.files[0];
      if (!file) return;
      setImporting(true);
      setImportFeedback(null);
      try {
        let data;
        if (format === "1password-1pux") {
          const buf = await file.arrayBuffer();
          const bytes = new Uint8Array(buf);
          let binary = "";
          bytes.forEach(b => binary += String.fromCharCode(b));
          data = btoa(binary);
        } else {
          const buf = await file.arrayBuffer();
          const head = new Uint8Array(buf, 0, Math.min(6, buf.byteLength));
          if (String.fromCharCode(...head) === "BLDBAK") {
            // An encrypted container chosen as a plain file: route it to
            // the passphrase dialog instead of dead-ending on a message.
            setImporting(false);
            openBackupPass("import");
            return;
          }
          data = await file.text();
          // Auto-detect our own backup: the header identifies it with no
          // collision risk, so a user restoring a Baluard backup never
          // needs to know what format their file is.
          if (data.slice(0, 512).includes("baluard.vault")) {
            format = "baluard";
          }
        }
        const payload = JSON.stringify(buildImportPayload(format, data));
        const resp = await daemon("vault.import", payload);
        const result = JSON.parse(resp);
        const msg = result.skipped
          ? t("settings.importSuccessSkipped", { imported: result.imported || 0, skipped: result.skipped })
          : t("settings.importSuccess", { imported: result.imported || 0 });
        setImportFeedback({ type: "success", text: msg });
        toastSuccess(msg);
        setImportSource("");
        await vault.refreshCiphers(t);
      } catch (e) {
        const msg = t("settings.importFailed", { error: sanitizeError(e, t) });
        setImportFeedback({ type: "error", text: msg });
        toastError(msg);
      } finally {
        setImporting(false);
      }
    };
    input.click();
  }

  async function doExport(format) {
    setExporting(true);
    setExportFeedback(null);
    try {
      const r = await invoke("export_save_plain", { format });
      // saved=false is the user cancelling the save dialog: stay silent
      // (desktop parity with the recovery sheet and the encrypted backup).
      if (r && r.saved) {
        const msg = t("settings.exportComplete");
        setExportFeedback({ type: "success", text: msg });
        toastSuccess(msg);
      }
    } catch (e) {
      const msg = t("settings.exportFailed", { error: sanitizeError(e, t) });
      setExportFeedback({ type: "error", text: msg });
      toastError(msg);
    } finally {
      setExporting(false);
    }
  }

  function regenBackupPw() {
    setBackupPw(generatePassphrase(6, "-"));
  }

  async function confirmBackup() {
    const mode = backupMode();
    setBackupBusy(true);
    if (mode === "export") {
      setExportFeedback(null);
    } else {
      setImportFeedback(null);
    }
    try {
      if (mode === "export") {
        const r = await invoke("backup_save_encrypted", { passphrase: backupPw() });
        // saved=false is the user cancelling the save dialog: stay open,
        // stay silent (desktop parity with the recovery sheet).
        if (r && r.saved) {
          const msg = t("settings.backupChecked", { n: r.entries });
          setExportFeedback({ type: "success", text: msg });
          toastSuccess(msg);
          closeBackupPass();
        }
      } else {
        const resp = await invoke("backup_import_encrypted", { passphrase: backupPw() });
        if (resp !== null) {
          const result = JSON.parse(resp);
          const msg = t("settings.importSuccess", { imported: result.imported || 0 });
          setImportFeedback({ type: "success", text: msg });
          toastSuccess(msg);
          closeBackupPass();
          await vault.refreshCiphers(t);
        }
      }
    } catch (e) {
      const msg = t("settings.backupFailed", { error: sanitizeError(e, t) });
      if (mode === "export") {
        setExportFeedback({ type: "error", text: msg });
      } else {
        setImportFeedback({ type: "error", text: msg });
      }
      toastError(msg);
    } finally {
      setBackupBusy(false);
    }
  }

  return (
    <Transition name="fade">
      <Show when={vault.showSettingsModal()}>
        <div
          ref={dialogRef}
          role="dialog"
          aria-modal="true"
          aria-labelledby="settings-title"
          class="fixed inset-0 bg-black/60 flex items-center justify-center z-[100]"
          onClick={() => vault.setShowSettingsModal(false)}
        >
          <FocusTrap containerRef={dialogRef} onEscape={() => vault.setShowSettingsModal(false)} />
          <div ref={modalBodyRef} class="bg-[var(--color-card)] border border-[var(--color-border)] rounded-2xl shadow-2xl w-[920px] max-w-[94vw] max-h-[90vh] flex flex-col overflow-hidden" onClick={e => e.stopPropagation()}>
            {/* Header */}
            <div class="p-6 pb-4 border-b border-[var(--color-border)] flex items-center justify-between shrink-0">
              <h3 id="settings-title" class="text-lg font-bold text-[var(--color-text)]">{t("settings.title")}</h3>
              <button
                 onClick={() => vault.setShowSettingsModal(false)}
                 class="p-1.5 text-[var(--color-muted)] hover:text-[var(--color-text)] hover:bg-[var(--color-sidebar)] rounded-lg border border-transparent hover:border-[var(--color-border)] transition-all cursor-pointer flex items-center justify-center"
                 title={t("entry.close")}
               >
                 <IconX class="w-4 h-4" />
               </button>
            </div>

            <div class="flex flex-1 min-h-0">
              {/* Settings navigation */}
              <nav aria-label={t("settings.title")} class="w-48 shrink-0 overflow-y-auto p-3 space-y-1 border-r border-[var(--color-border)] bg-[var(--color-sidebar)]/30">
                <TabButton id="general" icon={IconCog} label={t("settings.tabGeneral")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="data" icon={IconShield} label={t("settings.tabData")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="sync" icon={IconRefresh} label={t("settings.tabSync")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="shared-vaults" icon={IconUsers} label={t("settings.tabSharedVaults")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="direct-sharing" icon={IconSwitch} label={t("settings.tabDirectSharing")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="devices" icon={IconMonitor} label={t("settings.tabDevices")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="agents" icon={IconBot} label={t("settings.tabAgents")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="bridge" icon={IconGlobe} label={t("settings.tabBridge")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="legacy" icon={IconHandshake} label={t("settings.tabLegacy")} active={activeTab()} setActiveTab={handleTabChange} />
                <TabButton id="about" icon={IconInfo} label={t("settings.tabAbout")} active={activeTab()} setActiveTab={handleTabChange} />
              </nav>

              {/* Content */}
              <div ref={contentRef} class="motion-fade flex-1 min-w-0 overflow-y-auto p-6 space-y-6" key={activeTab()}>
              <Show when={activeTab() === "general"}>
                {/* Section 1: Profile & Appearance */}
                <div class="text-[11px] font-bold uppercase tracking-wider text-[var(--color-muted)]">
                  {t("settings.sectionProfileAppearance")}
                </div>
                {/* Profile */}
                <div class="space-y-3">
                  <label class="text-xs font-bold text-[var(--color-text)]">{t("settings.profile")}</label>
                  <p class="text-[10px] text-[var(--color-muted)]">{t("settings.profileDesc")}</p>
                  <div class="flex items-center gap-4">
                    <div class="shrink-0 flex flex-col items-center gap-1.5">
                      <div class="relative w-16 h-16">
                        <Show when={avatarB64()} fallback={
                          <div class="w-full h-full rounded-full bg-gradient-to-tr from-[var(--color-accent)] to-[var(--color-primary)] flex items-center justify-center text-[var(--color-sidebar)] font-extrabold text-lg shadow-md border border-[var(--color-border)]">
                            {(displayName() || "?").slice(0, 2).toUpperCase()}
                          </div>
                        }>
                          <img
                            src={`data:image/${avatarExt() === "jpg" ? "jpeg" : avatarExt()};base64,${avatarB64()}`}
                            alt="Avatar"
                            class="w-full h-full rounded-full object-cover shadow-md border border-[var(--color-border)]"
                          />
                        </Show>
                        <label
                          class="absolute bottom-0 right-0 w-6 h-6 rounded-full bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] flex items-center justify-center cursor-pointer shadow-md border border-[var(--color-sidebar)] transition-all hover:scale-105 active:scale-95"
                          title={t("settings.changeAvatar")}
                          aria-label={t("settings.changeAvatar")}
                        >
                          <IconPencil class="w-3 h-3" />
                          <input type="file" accept="image/*" class="hidden" onChange={handleAvatarUpload} />
                        </label>
                      </div>
                      <Show when={avatarB64()}>
                        <button
                          onClick={removeAvatar}
                          class="text-[10px] text-[var(--color-muted)] hover:text-red-400 cursor-pointer transition-colors"
                        >{t("settings.removeAvatar")}</button>
                      </Show>
                    </div>
                    <div class="flex-1 min-w-0">
                      <label class="text-[10px] font-bold text-[var(--color-muted)] uppercase tracking-wider">{t("settings.displayName")}</label>
                      <input
                        type="text"
                        placeholder={t("settings.displayNamePlaceholder")}
                        class="w-full mt-1 px-3 py-2 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] text-xs text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
                        value={displayName()}
                        onInput={e => setDisplayName(e.target.value)}
                        onBlur={saveProfile}
                        autocomplete="off"
                      />
                    </div>
                  </div>
                </div>

                {/* Theme Settings */}
                <div class="space-y-2">
                  <label class="text-xs font-bold text-[var(--color-text)]">{t("settings.appTheme")}</label>
                  <div class="grid grid-cols-3 gap-3">
                    <button
                      onClick={() => changeTheme("system")}
                      class={`flex items-center justify-center gap-2 p-3 rounded-xl border transition-all cursor-pointer ${theme() === "system" ? "bg-[var(--color-sidebar)] text-[var(--color-primary-strong)] border-[var(--color-primary)]" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:border-[var(--color-text)]"}`}
                    >
                      <IconMonitor class="w-4 h-4" />
                      <span class="text-xs font-bold">{t("settings.themeSystem")}</span>
                    </button>
                    <button
                      onClick={() => changeTheme("dark")}
                      class={`flex items-center justify-center gap-2 p-3 rounded-xl border transition-all cursor-pointer ${theme() === "dark" ? "bg-[var(--color-sidebar)] text-[var(--color-primary-strong)] border-[var(--color-primary)]" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:border-[var(--color-text)]"}`}
                    >
                      <IconMoon class="w-4 h-4" />
                      <span class="text-xs font-bold">{t("settings.darkMode")}</span>
                    </button>
                    <button
                      onClick={() => changeTheme("light")}
                      class={`flex items-center justify-center gap-2 p-3 rounded-xl border transition-all cursor-pointer ${theme() === "light" ? "bg-[var(--color-sidebar)] text-[var(--color-primary-strong)] border-[var(--color-primary)]" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:border-[var(--color-text)]"}`}
                    >
                      <IconSunFull class="w-4 h-4" />
                      <span class="text-xs font-bold">{t("settings.lightMode")}</span>
                    </button>
                  </div>
                </div>

                {/* Section 2: Security & Privacy */}
                <div class="pt-4 border-t border-[var(--color-border)] text-[11px] font-bold uppercase tracking-wider text-[var(--color-muted)]">
                  {t("settings.sectionSecurityPrivacy")}
                </div>
                {/* Auto-lock Settings */}
                <div class="space-y-3">
                  <div class="flex flex-col">
                    <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.autolockTimeout")}</span>
                    <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.autolockDesc")}</span>
                  </div>
                  <div class="flex items-center gap-3">
                    <select
                      value={timeoutToken()}
                      onChange={(e) => saveAutoLock(e.currentTarget.value)}
                      class="flex-1 px-3 py-2.5 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] text-xs text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all cursor-pointer"
                      aria-label={t("settings.autolockTimeout")}
                    >
                      <For each={VAULT_TIMEOUT_PRESETS}>
                        {(p) => <option value={p.token}>{t(`settings.timeoutPreset.${p.token}`)}</option>}
                      </For>
                    </select>
                    <Show when={saved()}>
                      <span class="text-[10px] text-[var(--color-primary-strong)] font-bold shrink-0">{t("settings.saved")}</span>
                    </Show>
                  </div>
                </div>

                {/* Quick Unlock (Biometric) Settings */}
                <div class="pt-4 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.quickUnlock")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.quickUnlockLongDesc")}</span>
                    </div>
                    <Show when={biometricAvailable()} fallback={
                      <div class="text-[10px] text-[var(--color-muted)] bg-[var(--color-sidebar)] px-2.5 py-1 rounded-lg border border-[var(--color-border)] font-bold">{t("settings.unsupported")}</div>
                    }>
                      <Show when={biometricEnabled()} fallback={
                        <button
                          onClick={toggleBiometric}
                          disabled={showBiometricInput()}
                          class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${showBiometricInput() ? "opacity-50 cursor-not-allowed bg-transparent text-[var(--color-muted)] border-[var(--color-border)]" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                        >
                          {t("settings.enable")}
                        </button>
                      }>
                        <button
                          onClick={toggleBiometric}
                          class="px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer btn-active-green"
                        >
                          {t("settings.enabled")}
                        </button>
                      </Show>
                    </Show>
                  </div>

                  {/* Audit C3: platforms without a per-read keychain gate */}
                  <Show when={biometricEnabled() && !biometricReadGated()}>
                    <div class="mt-2 p-2.5 rounded-lg border border-[var(--color-danger)] bg-[var(--color-sidebar)] text-[10px] text-[var(--color-danger-strong)] leading-relaxed">
                      {t("settings.quickUnlockNoReadGate")}
                    </div>
                  </Show>

                  {/* Missing system keyring: print the fix, never run it */}
                  <Show when={!biometricAvailable() && biometricInstallHint()}>
                    <div class="mt-2 text-[10px] text-[var(--color-muted)] leading-relaxed">
                      {t("common.keyringMissing")}{" "}
                      <code class="font-mono bg-[var(--color-sidebar)] border border-[var(--color-border)] px-1.5 py-0.5 rounded">{biometricInstallHint()}</code>
                    </div>
                  </Show>

                  <Show when={biometricAvailable() && showBiometricInput()}>
                    <div class="mt-3 p-3 bg-[var(--color-sidebar)] border border-[var(--color-border)] rounded-xl space-y-3">
                      <div class="text-[10px] text-[var(--color-muted)] font-bold">
                        {t("settings.promptQuickUnlock")}
                      </div>
                      {/* P1d: explicit shared-enrollment warning before enabling */}
                      <div class="text-[10px] text-[var(--color-warning)] leading-relaxed">
                        {t("settings.quickUnlockSharedWarning")}
                      </div>
                      <div class="flex items-center gap-2">
                        <input
                          type="password"
                          placeholder={t("entry.passwordPlaceholder")}
                          class="flex-1 px-3 py-1.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
                          value={biometricPassword()}
                          onInput={e => setBiometricPassword(e.target.value)}
                          onKeyDown={e => e.key === "Enter" && confirmBiometricEnable()}
                        />
                        <button
                          onClick={confirmBiometricEnable}
                          class="px-3 py-1.5 rounded-lg bg-[var(--color-primary)] text-[var(--color-primary-text)] font-bold hover:bg-[var(--color-primary-hover)] transition-all cursor-pointer text-xs"
                        >
                          {t("settings.enable")}
                        </button>
                        <button
                          onClick={() => { setShowBiometricInput(false); setBiometricPassword(""); }}
                          class="px-2 py-1.5 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer text-xs"
                        >
                          {t("entry.cancel")}
                        </button>
                      </div>
                    </div>
                  </Show>
                </div>

                {/* Quick Unlock (Session PIN) Settings */}
                <div class="pt-4 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.pinUnlock")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.pinLongDesc")}</span>
                    </div>
                    <Show when={pinEnabled()} fallback={
                      <button
                        onClick={togglePin}
                        disabled={showPinSetup()}
                        class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${showPinSetup() ? "opacity-50 cursor-not-allowed bg-transparent text-[var(--color-muted)] border-[var(--color-border)]" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                      >
                        {t("settings.enable")}
                      </button>
                    }>
                      <button
                        onClick={togglePin}
                        class="px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer btn-active-green"
                      >
                        {t("settings.enabled")}
                      </button>
                    </Show>
                  </div>

                  <Show when={showPinSetup()}>
                    <div class="mt-3 p-3 bg-[var(--color-sidebar)] border border-[var(--color-border)] rounded-xl space-y-3">
                      <div class="text-[10px] text-[var(--color-warning)] font-bold">
                        {t("settings.pinWarning")}
                      </div>
                      {/* P1d: explicit shared-enrollment warning before enabling */}
                      <div class="text-[10px] text-[var(--color-warning)] leading-relaxed">
                        {t("settings.pinSharedWarning")}
                      </div>
                      <div class="space-y-2">
                        <input
                          type="password"
                          placeholder={t("entry.passwordPlaceholder")}
                          class="w-full px-3 py-1.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
                          value={pinPassword()}
                          onInput={e => setPinPassword(e.target.value)}
                        />
                        <input
                          type="password"
                          inputmode="numeric"
                          pattern="[0-9]*"
                          maxlength="6"
                          placeholder={t("settings.pinPlaceholder")}
                          class="w-full px-3 py-1.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs text-[var(--color-text)] text-center tracking-[0.4em] outline-none focus:border-[var(--color-primary)] transition-all"
                          value={pinValue()}
                          onInput={e => setPinValue(e.target.value.replace(/\D/g, "").slice(0, 6))}
                        />
                        <input
                          type="password"
                          inputmode="numeric"
                          pattern="[0-9]*"
                          maxlength="6"
                          placeholder={t("settings.pinConfirmPlaceholder")}
                          class="w-full px-3 py-1.5 rounded-lg bg-[var(--color-bg)] border border-[var(--color-border)] text-xs text-[var(--color-text)] text-center tracking-[0.4em] outline-none focus:border-[var(--color-primary)] transition-all"
                          value={pinConfirm()}
                          onInput={e => setPinConfirm(e.target.value.replace(/\D/g, "").slice(0, 6))}
                          onKeyDown={e => e.key === "Enter" && confirmPinEnable()}
                        />
                      </div>
                      <div class="flex items-center gap-2">
                        <button
                          onClick={confirmPinEnable}
                          class="px-3 py-1.5 rounded-lg bg-[var(--color-primary)] text-[var(--color-primary-text)] font-bold hover:bg-[var(--color-primary-hover)] transition-all cursor-pointer text-xs"
                        >
                          {t("settings.enable")}
                        </button>
                        <button
                          onClick={() => { setShowPinSetup(false); setPinPassword(""); setPinValue(""); setPinConfirm(""); }}
                          class="px-2 py-1.5 rounded-lg text-[var(--color-muted)] hover:text-[var(--color-text)] cursor-pointer text-xs"
                        >
                          {t("entry.cancel")}
                        </button>
                      </div>
                    </div>
                  </Show>
                </div>

                {/* Favicon Settings */}
                <div class="space-y-3 pt-4 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.faviconLabel")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.faviconDesc")}</span>
                    </div>
                    <button
                      onClick={toggleFetchFavicons}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${fetchFavicons() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {fetchFavicons() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>

                  {/* Screen capture visibility (tao maps it to NSWindowSharingType.none
                      on macOS and SetWindowDisplayAffinity on Windows; Linux has no
                      backend, so the row hides there instead of toggling nothing) */}
                  <Show when={!isLinux()}>
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.allowScreenshots")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.allowScreenshotsDesc")}</span>
                    </div>
                    <button
                      data-testid="allow-screenshots-toggle"
                      onClick={toggleAllowScreenshots}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${allowScreenshots() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {allowScreenshots() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                  </Show>
                </div>

                {/* Section 3: App Behavior & Updates */}
                <div class="pt-4 border-t border-[var(--color-border)] text-[11px] font-bold uppercase tracking-wider text-[var(--color-muted)]">
                  {t("settings.sectionAppBehavior")}
                </div>

                {/* Run in the background (close behavior) */}
                <div class="space-y-3">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.runInBackgroundLabel")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.runInBackgroundDesc")}</span>
                    </div>
                    <button
                      onClick={toggleRunInBackground}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${runInBackground() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {runInBackground() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                  <Show when={isMac && runInBackground()}>
                    <div class="flex items-center justify-between pl-4 border-l border-[var(--color-border)]">
                      <div class="flex flex-col flex-1 pr-4">
                        <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.closeToTrayLabel")}</span>
                        <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.closeToTrayDesc")}</span>
                      </div>
                      <button
                        data-testid="close-to-tray-toggle"
                        onClick={toggleCloseToTray}
                        class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${closeToTray() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                      >
                        {closeToTray() ? t("settings.enabled") : t("settings.disabled")}
                      </button>
                    </div>
                  </Show>
                </div>

                {/* Launch at login (OS autostart) + start hidden in tray */}
                <div class="space-y-3 pt-4 border-t border-[var(--color-border)]">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.launchAtLoginLabel")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.launchAtLoginDesc")}</span>
                    </div>
                    <button
                      data-testid="launch-at-login-toggle"
                      onClick={toggleLaunchAtLogin}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${launchAtLogin() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {launchAtLogin() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.relayHostLabel")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.relayHostDesc")}</span>
                      <Show when={relayAddr()}>
                        <code class="text-[10px] font-mono text-[var(--color-text)] mt-1 select-all">{relayAddr()}</code>
                      </Show>
                    </div>
                    <button
                      data-testid="relay-host-toggle"
                      onClick={toggleRelayHost}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${relayAddr() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {relayAddr() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                  {/* Relay sub-setting: proxy awareness, locked while the relay runs */}
                  <div class="flex items-center justify-between pl-4 border-l border-[var(--color-border)]">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.relayHostTrustProxy")}</span>
                    </div>
                    <button
                      data-testid="relay-trust-proxy-toggle"
                      disabled={!!relayAddr()}
                      onClick={() => setRelayTrustProxy(!relayTrustProxy())}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all ${relayTrustProxy() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)]"} ${relayAddr() ? "opacity-50 cursor-not-allowed" : "cursor-pointer"}`}
                    >
                      {relayTrustProxy() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.startHiddenLabel")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.startHiddenDesc")}</span>
                    </div>
                    <button
                      data-testid="start-hidden-toggle"
                      onClick={toggleStartHidden}
                      class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${startHidden() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                    >
                      {startHidden() ? t("settings.enabled") : t("settings.disabled")}
                    </button>
                  </div>
                </div>

                <UpdateSettingsRow />

                {/* Advanced options (SSH agent + Linux compatible rendering) */}
                <details
                  data-testid="settings-advanced-details"
                  class="pt-4 border-t border-[var(--color-border)]"
                >
                  <summary class="cursor-pointer select-none list-none flex items-center justify-between py-1 text-xs font-bold text-[var(--color-text)] hover:text-[var(--color-primary-strong)] transition-colors">
                    <div class="flex flex-col">
                      <span>{t("settings.advancedOptions")}</span>
                      <span class="text-[10px] font-normal text-[var(--color-muted)] mt-0.5">
                        {t("settings.advancedOptionsDesc")}
                      </span>
                    </div>
                    <span class="text-[10px] font-semibold text-[var(--color-muted)]">▾</span>
                  </summary>
                  <div class="mt-4 space-y-4">
                    {/* SSH agent (serve vault keys over the local agent socket) */}
                    <div class="space-y-3">
                      <div class="flex items-center justify-between">
                        <div class="flex flex-col flex-1 pr-4">
                          <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.sshAgentLabel")}</span>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.sshAgentDesc")}</span>
                        </div>
                        <button
                          data-testid="ssh-agent-toggle"
                          onClick={toggleSshAgent}
                          class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${sshAgent() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                        >
                          {sshAgent() ? t("settings.enabled") : t("settings.disabled")}
                        </button>
                      </div>
                      <div class="flex items-center justify-between">
                        <div class="flex flex-col flex-1 pr-4">
                          <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.sshAgentAutoApproveLabel")}</span>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.sshAgentAutoApproveDesc")}</span>
                        </div>
                        <button
                          data-testid="ssh-agent-auto-approve-toggle"
                          onClick={toggleSshAgentAutoApprove}
                          class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${sshAgentAutoApprove() ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                        >
                          {sshAgentAutoApprove() ? t("settings.enabled") : t("settings.disabled")}
                        </button>
                      </div>
                    </div>

                    {/* Linux compatible rendering (WebKitGTK blank-window fix). */}
                    <Show when={isLinux()}>
                      <div class="space-y-3 pt-4 border-t border-[var(--color-border)]">
                        <div class="flex items-center justify-between">
                          <div class="flex flex-col flex-1 pr-4">
                            <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.compatibleRenderingLabel")}</span>
                            <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.compatibleRenderingDesc")}</span>
                          </div>
                          <button
                            onClick={cycleCompatibleRendering}
                            class={`px-4 py-2 rounded-xl border text-xs font-bold transition-all cursor-pointer ${(renderSetting() === true || (renderSetting() === null && renderActive())) ? "btn-active-green" : "bg-transparent text-[var(--color-muted)] border-[var(--color-border)] hover:text-[var(--color-text)]"}`}
                          >
                            {renderSetting() === null ? t("settings.compatibleRenderingAuto") : renderSetting() ? t("settings.enabled") : t("settings.disabled")}
                          </button>
                        </div>
                      </div>
                    </Show>
                  </div>
                </details>
              </Show>

              <Show when={activeTab() === "agents"}>
                <AgentSettingsRow />
                <McpPairingsSection />
              </Show>

              <Show when={activeTab() === "data"}>
                {/* Device security chip: AND-wraps this device's key seal
                    with the platform keystore. Hidden unless capable. */}
                <Show when={hwStatus()?.capable || hwStatus()?.seal === "v2-hw" || hwStatus()?.enabled}>
                  <div class="space-y-3 mb-6" data-testid="hw-guard-card">
                    <div class="flex items-center justify-between">
                      <div class="flex flex-col flex-1 pr-4">
                        <span class="text-xs font-bold text-[var(--color-text)]">{hwText("settings.hwTitle")}</span>
                        <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.hwDesc")}</span>
                        <span class="text-[10px] text-[var(--color-muted)] mt-0.5">
                          {hwStatus()?.enabled ? hwText("settings.hwOn") : hwText("settings.hwOff")}
                        </span>
                        <Show when={hwStatus()?.enabled && hwStatus()?.attestation}>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">
                            {hwStatus()?.attestation === "verified"
                              ? t("settings.hwAttestVerified")
                              : t("settings.hwAttestUnknownShort")}
                          </span>
                        </Show>
                      </div>
                      <button
                        data-testid="hw-toggle"
                        onClick={() => { setHwPhraseAck(false); setHwConfirm(hwStatus()?.enabled ? "disable" : "enable") }}
                        disabled={hwBusy()}
                        class="px-5 py-2.5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                      >
                        {hwBusy() ? t("common.pleaseWait") : hwStatus()?.enabled ? t("settings.hwDisable") : t("settings.hwEnable")}
                      </button>
                    </div>
                    {/* Touch-wait: a tap key (FIDO security key) holds the
                        request until the user touches it. Cancel hides the
                        panel; the request itself resolves on the key's own
                        timeout and the toast still reports the outcome. */}
                    <Show when={hwBusy() && hwTapExpected() && !hwTouchHidden()}>
                      <div
                        data-testid="hw-touch-wait"
                        class="flex items-center justify-between border-t border-[var(--color-border)] pt-3"
                      >
                        <div class="flex flex-col flex-1 pr-4">
                          <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.hwTouchTitle")}</span>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">
                            {displayName()
                              ? t("settings.hwTouchBodyName", { name: displayName() })
                              : t("settings.hwTouchBody")}
                          </span>
                        </div>
                        <button
                          data-testid="hw-touch-cancel"
                          onClick={() => setHwTouchHidden(true)}
                          class="px-4 py-2 rounded-xl border border-[var(--color-border)] text-[var(--color-muted)] hover:text-[var(--color-text)] text-xs font-bold transition-all cursor-pointer shrink-0"
                        >
                          {t("common.hide")}
                        </button>
                      </div>
                    </Show>
                    {/* Per-use confirmation (Phase 5): the chip demands the
                        platform's own verification on every unlock. Only
                        offered when the seal is on and the chip supports it. */}
                    <Show when={hwStatus()?.enabled && hwStatus()?.consent_supported}>
                      <div class="flex items-center justify-between border-t border-[var(--color-border)] pt-3">
                        <div class="flex flex-col flex-1 pr-4">
                          <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.hwConsentTitle")}</span>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.hwConsentDesc")}</span>
                          <span class="text-[10px] text-[var(--color-muted)] mt-0.5">
                            {hwStatus()?.consent ? t("settings.hwConsentStatusOn") : t("settings.hwConsentStatusOff")}
                          </span>
                        </div>
                        <button
                          data-testid="hw-consent-toggle"
                          onClick={() => setHwConfirm(hwStatus()?.consent ? "consent-off" : "consent-on")}
                          disabled={hwBusy()}
                          class="px-5 py-2.5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                        >
                          {hwBusy() ? t("common.pleaseWait") : hwStatus()?.consent ? t("settings.hwConsentOff") : t("settings.hwConsentOn")}
                        </button>
                      </div>
                    </Show>
                  </div>
                </Show>

                <ConfirmModal
                  show={!!hwConfirm()}
                  idPrefix="hw-guard"
                  title={hwText(hwConfirm() === "enable" ? "settings.hwEnableTitle" : hwConfirm() === "disable" ? "settings.hwDisableTitle" : hwConfirm() === "consent-on" ? "settings.hwConsentOnTitle" : "settings.hwConsentOffTitle")}
                  body={hwText(hwConfirm() === "enable" ? "settings.hwEnableBody" : hwConfirm() === "disable" ? "settings.hwDisableBody" : hwConfirm() === "consent-on" ? "settings.hwConsentOnBody" : "settings.hwConsentOffBody")}
                  confirmLabel={t(hwConfirm() === "enable" ? "settings.hwEnable" : hwConfirm() === "disable" ? "settings.hwDisable" : hwConfirm() === "consent-on" ? "settings.hwConsentOn" : "settings.hwConsentOff")}
                  confirmVariant={hwConfirm() === "disable" || hwConfirm() === "consent-off" ? "danger" : "primary"}
                  confirmDisabled={hwConfirm() === "enable" && !hwPhraseAck()}
                  onConfirm={hwToggle}
                  onClose={() => { setHwPhraseAck(false); setHwConfirm(null) }}
                >
                  <Show when={hwConfirm() === "enable"}>
                    <label class="flex items-center gap-2 text-sm text-[var(--color-text)] cursor-pointer">
                      <input
                        type="checkbox"
                        data-testid="hw-guard-phrase-ack"
                        checked={hwPhraseAck()}
                        onChange={(e) => setHwPhraseAck(e.currentTarget.checked)}
                      />
                      {t("settings.hwPhraseAck")}
                    </label>
                  </Show>
                </ConfirmModal>

                {/* Security check: whole-vault password analysis, run on demand. */}
                <div class="space-y-3 mb-6">
                  <div class="flex items-center justify-between">
                    <div class="flex flex-col flex-1 pr-4">
                      <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.healthCheck")}</span>
                      <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.healthDesc")}</span>
                    </div>
                    <button
                      onClick={runHealthCheck}
                      disabled={healthBusy()}
                      class="px-5 py-2.5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                    >
                      {healthBusy() ? t("settings.healthChecking") : t("settings.healthRun")}
                    </button>
                  </div>
                </div>

                {/* Recovery phrase exit path */}
                <div class="space-y-3 mb-6">
                  <RecoveryPhraseCard />
                </div>

                {/* Import Section */}
                <div class="space-y-3">
                  <div class="flex flex-col">
                    <span class="text-xs font-bold text-[var(--color-text)]">{t("settings.importTitle")}</span>
                    <span class="text-[10px] text-[var(--color-muted)] mt-0.5">{t("settings.importDesc")}</span>
                  </div>
                  <div class="flex items-end gap-3">
                    <div class="flex-1">
                      <select
                        data-testid="import-source-select"
                        value={importSource() || ""}
                        disabled={importing()}
                        onChange={e => {
                          setImportSource(e.target.value);
                          setImportFeedback(null);
                        }}
                        class="w-full px-3 py-2.5 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] text-xs text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                      >
                        <option value="" disabled>{t("settings.chooseSource")}</option>
                        <For each={formats}>
                          {(f) => <option value={f.id}>{f.label}</option>}
                        </For>
                      </select>
                    </div>
                    <button
                      data-testid="import-submit-btn"
                      onClick={() => doImport(importSource())}
                      disabled={!importSource() || importing()}
                      class="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md disabled:opacity-40 disabled:cursor-not-allowed shrink-0"
                    >
                      <Show when={importing()}>
                        <IconSpinner class="w-3.5 h-3.5 shrink-0" />
                      </Show>
                      <span>{importing() ? t("settings.importing") : t("settings.import")}</span>
                    </button>
                  </div>
                  <Show when={importing()}>
                    <div
                      role="status"
                      aria-live="polite"
                      data-testid="import-processing"
                      class="motion-fade p-3 rounded-xl bg-[var(--color-sidebar)]/70 border border-[var(--color-border)] space-y-2"
                    >
                      <div class="flex items-center gap-2 text-xs font-semibold text-[var(--color-text)]">
                        <IconSpinner class="w-3.5 h-3.5 text-[var(--color-primary-strong)] shrink-0" />
                        <span>{t("settings.importing")}</span>
                      </div>
                      <div class="h-1 w-full rounded-full bg-[var(--color-border)] overflow-hidden">
                        <div class="h-full rounded-full bg-[var(--color-primary)] motion-progress-indeterminate" />
                      </div>
                    </div>
                  </Show>
                  <Show when={!importing() && importFeedback()}>
                    <DataFeedbackBanner feedback={importFeedback()} testId="import-feedback" />
                  </Show>
                </div>

                {/* Export Section */}
                <div class="space-y-3 pt-4 border-t border-[var(--color-border)]">
                  <label class="text-xs font-bold text-[var(--color-text)]">{t("settings.exportTitle")}</label>
                  <div class="grid grid-cols-3 gap-3">
                    <button
                      onClick={() => doExport("baluard")}
                      disabled={exporting()}
                      class="flex flex-col items-center justify-center gap-1 p-3 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] text-xs font-bold text-[var(--color-text)] transition-all cursor-pointer disabled:opacity-50"
                    >
                      <span class="flex items-center gap-2">
                        <IconDownload class="w-4 h-4 text-[var(--color-muted)]" />
                        {t("settings.exportBackup")}
                      </span>
                      <span class="text-[10px] font-normal text-[var(--color-muted)]">{t("settings.exportBackupHint")}</span>
                    </button>
                    <button
                      data-testid="backup-encrypted"
                      onClick={() => window.__baluardReprompt?.show(() => openBackupPass("export"))}
                      disabled={exporting()}
                      class="flex flex-col items-center justify-center gap-1 p-3 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] text-xs font-bold text-[var(--color-text)] transition-all cursor-pointer disabled:opacity-50"
                    >
                      <span class="flex items-center gap-2">
                        <IconDownload class="w-4 h-4 text-[var(--color-muted)]" />
                        {t("settings.backupExport")}
                      </span>
                      <span class="text-[10px] font-normal text-[var(--color-muted)]">{t("settings.backupExportHint")}</span>
                    </button>
                    <button
                      onClick={() => doExport("bw-csv")}
                      disabled={exporting()}
                      class="flex flex-col items-center justify-center gap-1 p-3 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] text-xs font-bold text-[var(--color-text)] transition-all cursor-pointer disabled:opacity-50"
                    >
                      <span class="flex items-center gap-2">
                        <IconDownload class="w-4 h-4 text-[var(--color-muted)]" />
                        {t("settings.exportSpreadsheet")}
                      </span>
                      <span class="text-[10px] font-normal text-[var(--color-muted)]">{t("settings.exportSpreadsheetHint")}</span>
                    </button>
                  </div>
                  <Show when={exportFeedback()}>
                    <DataFeedbackBanner feedback={exportFeedback()} testId="export-feedback" />
                  </Show>
                </div>
              </Show>

              <Show when={activeTab() === "sync"}>
                <SyncTab />
              </Show>

              <Show when={activeTab() === "shared-vaults"}>
                <SubTabBar
                  label={t("settings.tabSharedVaults")}
                  active={sharedVaultTab()}
                  onChange={handleSharedVaultTabChange}
                  tabs={[
                    { id: "people", label: t("settings.tabPeople") },
                    { id: "collections", label: t("settings.tabCollections") },
                    { id: "groups", label: t("settings.tabGroups") },
                    { id: "space", label: t("settings.tabSpace") },
                  ]}
                />
                <div
                  role="tabpanel"
                  id={`settings-tabpanel-${sharedVaultTab()}`}
                  aria-labelledby={`settings-subtab-${sharedVaultTab()}`}
                >
                  <Show when={sharedVaultTab() === "people"}>
                    <PeopleTab />
                  </Show>
                  <Show when={sharedVaultTab() === "collections"}>
                    <CollectionsTab />
                  </Show>
                  <Show when={sharedVaultTab() === "groups"}>
                    <GroupsTab />
                  </Show>
                  <Show when={sharedVaultTab() === "space"}>
                    <SpaceTab />
                  </Show>
                </div>
              </Show>

              <Show when={activeTab() === "direct-sharing"}>
                <SubTabBar
                  label={t("settings.tabDirectSharing")}
                  active={directSharingTab()}
                  onChange={handleDirectSharingTabChange}
                  tabs={[
                    { id: "contacts", label: t("settings.tabContacts") },
                    { id: "outboxes", label: t("settings.tabOutboxes") },
                  ]}
                />
                <div
                  role="tabpanel"
                  id={`settings-tabpanel-${directSharingTab()}`}
                  aria-labelledby={`settings-subtab-${directSharingTab()}`}
                >
                  <Show when={directSharingTab() === "contacts"}>
                    <ContactsTab />
                  </Show>
                  <Show when={directSharingTab() === "outboxes"}>
                    <OutboxesTab />
                  </Show>
                </div>
              </Show>

              <Show when={activeTab() === "devices"}>
                <DeviceFleetPanel />
              </Show>
              <Show when={activeTab() === "legacy"}>
                <LegacyTab />
              </Show>
              <Show when={activeTab() === "about"}>
                <AboutTab />
              </Show>
              <Show when={activeTab() === "bridge"}>
                <BridgeTab />
              </Show>
              </div>
            </div>

            {/* Encrypted-backup passphrase dialog (§7). One dialog, both
                directions. Export prefills a generated 6-word passphrase and
                requires the saved acknowledgment; import explains this is the
                backup's password, not the master password. */}
            <Show when={backupMode()}>
              <div
                ref={backupDialogRef}
                data-testid="backup-pass-dialog"
                class="fixed inset-0 bg-black/60 flex items-center justify-center z-[110]"
                onClick={() => !backupBusy() && closeBackupPass()}
              >
                <FocusTrap containerRef={backupDialogRef} onEscape={() => !backupBusy() && closeBackupPass()} />
                <div
                  class="bg-[var(--color-card)] border border-[var(--color-border)] rounded-2xl shadow-2xl w-[460px] max-w-[92vw] p-5 space-y-3"
                  onClick={(e) => e.stopPropagation()}
                >
                  <label class="text-sm font-bold text-[var(--color-text)]">
                    {backupMode() === "export" ? t("settings.backupPassTitleExport") : t("settings.backupPassTitleImport")}
                  </label>
                  <p class="text-xs text-[var(--color-muted)]">
                    {backupMode() === "export" ? t("settings.backupPassDesc") : t("settings.backupPassImportDesc")}
                  </p>
                  <div class="flex gap-2">
                    <input
                      data-testid="backup-pass-input"
                      value={backupPw()}
                      onInput={(e) => setBackupPw(e.currentTarget.value)}
                      type={backupMode() === "export" ? "text" : "password"}
                      spellcheck={false}
                      autocomplete="off"
                      class="flex-1 px-3 py-2 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] text-xs font-mono text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
                    />
                    <Show when={backupMode() === "export"}>
                      <button
                        onClick={regenBackupPw}
                        title={t("settings.backupRegenerate")}
                        class="px-2.5 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] transition-all cursor-pointer"
                      >
                        <IconRefresh class="w-4 h-4 text-[var(--color-muted)]" />
                      </button>
                      <button
                        onClick={() => copyToClipboard(backupPw())}
                        title={t("common.copy")}
                        class="px-2.5 rounded-xl border border-[var(--color-border)] hover:border-[var(--color-primary)] transition-all cursor-pointer"
                      >
                        <IconCopy class="w-4 h-4 text-[var(--color-muted)]" />
                      </button>
                    </Show>
                  </div>
                  <Show when={backupMode() === "export"}>
                    <input
                      value={backupPwConfirm()}
                      onInput={(e) => setBackupPwConfirm(e.currentTarget.value)}
                      placeholder={t("settings.backupPassConfirmLabel")}
                      spellcheck={false}
                      autocomplete="off"
                      class="w-full px-3 py-2 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)] text-xs font-mono text-[var(--color-text)] outline-none focus:border-[var(--color-primary)] transition-all"
                    />
                    <label class="flex items-start gap-2 text-xs text-[var(--color-text)] cursor-pointer">
                      <input
                        data-testid="backup-saved-ack"
                        type="checkbox"
                        checked={backupPwSaved()}
                        onChange={(e) => setBackupPwSaved(e.currentTarget.checked)}
                        class="mt-0.5 accent-[var(--color-primary)]"
                      />
                      {t("settings.backupSavedAck")}
                    </label>
                  </Show>
                  <div class="flex justify-end gap-2 pt-1">
                    <button
                      data-testid="backup-cancel"
                      onClick={closeBackupPass}
                      disabled={backupBusy()}
                      class="px-4 py-2 rounded-xl text-xs text-[var(--color-muted)] hover:text-[var(--color-text)] transition-all cursor-pointer disabled:opacity-40"
                    >
                      {t("common.cancel")}
                    </button>
                    <button
                      data-testid="backup-confirm"
                      onClick={confirmBackup}
                      disabled={
                        backupBusy() ||
                        backupPw().length < 8 ||
                        (backupMode() === "export" &&
                          (backupPw() !== backupPwConfirm() || !backupPwSaved()))
                      }
                      class="inline-flex items-center justify-center gap-2 px-5 py-2 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md disabled:opacity-40 disabled:cursor-not-allowed"
                    >
                      <Show when={backupBusy()}>
                        <IconSpinner class="w-3.5 h-3.5 shrink-0" />
                      </Show>
                      <span>{backupMode() === "export" ? t("settings.exportBackup") : t("settings.import")}</span>
                    </button>
                  </div>
                </div>
              </div>
            </Show>

            {/* Security check findings. The report is already grouped
                weak/reused/old server-side; entries localize via the
                machine kind with the raw reason as fallback. */}
            <Show when={healthOpen() && healthReport()}>
              <div
                ref={healthDialogRef}
                class="fixed inset-0 bg-black/60 flex items-center justify-center z-[110]"
                onClick={() => setHealthOpen(false)}
              >
                <FocusTrap containerRef={healthDialogRef} onEscape={() => setHealthOpen(false)} />
                <div
                  class="bg-[var(--color-card)] border border-[var(--color-border)] rounded-2xl shadow-2xl w-[560px] max-w-[92vw] max-h-[80vh] flex flex-col"
                  onClick={(e) => e.stopPropagation()}
                >
                  <div class="p-5 pb-3 border-b border-[var(--color-border)]">
                    <label class="text-sm font-bold text-[var(--color-text)]">{t("settings.healthCheck")}</label>
                  </div>
                  <div class="flex-1 overflow-y-auto p-5 space-y-4">
                    <For each={["weak", "reused", "old"]}>
                      {(group) => (
                        <Show when={(healthReport()[group] || []).length > 0}>
                          <div class="space-y-1.5">
                            <div class="text-xs font-bold text-[var(--color-text)]">
                              {t(group === "weak" ? "settings.healthWeak" : group === "reused" ? "settings.healthReused" : "settings.healthOld")} ({healthReport()[group].length})
                            </div>
                            <For each={healthReport()[group]}>
                              {(f) => (
                                <div class="px-3 py-2 rounded-xl bg-[var(--color-sidebar)] border border-[var(--color-border)]" data-testid="health-finding">
                                  <div class="text-xs text-[var(--color-text)]">{f.name}</div>
                                  <div class="text-[10px] text-[var(--color-muted)] mt-0.5">{healthReason(f)}</div>
                                </div>
                              )}
                            </For>
                          </div>
                        </Show>
                      )}
                    </For>
                    <Show when={
                      (healthReport().weak?.length ?? 0) +
                        (healthReport().reused?.length ?? 0) +
                        (healthReport().old?.length ?? 0) === 0
                    }>
                      <p class="text-xs text-[var(--color-muted)]">{t("settings.healthEmpty")}</p>
                    </Show>
                  </div>
                  <div class="p-5 pt-3 border-t border-[var(--color-border)] flex justify-end">
                    <button
                      onClick={() => setHealthOpen(false)}
                      class="px-5 py-2 rounded-xl bg-[var(--color-primary)] hover:bg-[var(--color-primary-hover)] text-[var(--color-primary-text)] text-xs font-bold transition-all cursor-pointer shadow-md"
                    >
                      {t("common.close")}
                    </button>
                  </div>
                </div>
              </div>
            </Show>
          </div>
        </div>
      </Show>
    </Transition>
  );
}
