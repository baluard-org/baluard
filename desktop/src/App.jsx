import { onSettled, onCleanup, Show, createSignal, createEffect } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { initDeepLink, flushPendingEntry } from "./lib/deepLink.js";
import { useI18n } from "./i18n/index.jsx";
import { daemon, showWindow, getDesktopPrefs, updateDesktopPrefs, setTrayP2p } from "./lib/daemon.js";
import { toastInfo } from "./context/toastSignal.js";
import { disableAutofill } from "./lib/disableAutofill.js";
import { useAuth } from "./context/AuthContext.jsx";
import { VaultProvider } from "./context/VaultContext.jsx";
import { VaultSwitcherProvider } from "./context/VaultSwitcherContext.jsx";
import { AutoSyncProvider } from "./context/AutoSyncContext.jsx";
import { ConflictResolutionProvider } from "./context/ConflictResolutionContext.jsx";
import { UpdateProvider } from "./context/UpdateContext.jsx";
import { AgentApprovalProvider } from "./context/AgentApprovalContext.jsx";

import LoginScreen from "./components/LoginScreen.jsx";
import RecoveryScreen from "./components/RecoveryScreen.jsx";
import RecoverVaultScreen from "./components/RecoverVaultScreen.jsx";
import CreateVaultScreen from "./components/CreateVaultScreen.jsx";
import SetupScreen from "./components/SetupScreen.jsx";
import WelcomeScreen from "./components/WelcomeScreen.jsx";
import VaultView from "./components/VaultView.jsx";
import AutoSyncIndicator from "./components/AutoSyncIndicator.jsx";
import ConflictResolutionPanel from "./components/ConflictResolutionPanel.jsx";
import ToastContainer from "./components/ToastContainer.jsx";
import UpdateBanner from "./components/UpdateBanner.jsx";
import StorageCleanupGate from "./components/StorageCleanupGate.jsx";

// D79 version gate: after an update, a stale daemon (the bundled sidecar
// did not get replaced) must be impossible to talk to, not quietly wrong.
// This blocks the whole app until the versions agree again.
function VersionGate(props) {
  const { t } = useI18n();
  return (
    <div class="absolute inset-0 z-[100] bg-[var(--color-bg, #101014)] flex items-center justify-center p-8">
      <div class="max-w-sm text-center space-y-3">
        <div class="text-sm font-bold text-[var(--color-text)]">{t("update.versionMismatchTitle")}</div>
        <p class="text-xs text-[var(--color-muted)] whitespace-pre-line">{t("update.versionMismatchBody")}</p>
        <p class="text-[10px] text-[var(--color-muted)] font-mono">{props.detail}</p>
      </div>
    </div>
  );
}

export default function App() {
  const auth = useAuth();
  const { t } = useI18n();
  const [versionMismatch, setVersionMismatch] = createSignal(null);

  // Audit C8/D9: the dev conflict trigger is dynamically imported and only
  // in dev builds. Vite drops `if (import.meta.env.DEV)` blocks statically
  // in `vite build`, so the import() (and the whole trigger + mock chunk,
  // Math.random included) never lands in a production bundle.
  const [ConflictDevTrigger, setConflictDevTrigger] = createSignal(null);
  function DevTriggerSlot() {
    const Comp = ConflictDevTrigger();
    return Comp ? <Comp /> : null;
  }

  onSettled(() => {
    if (import.meta.env.DEV) {
      import("./lib/conflictDevTriggers.jsx").then((m) =>
        setConflictDevTrigger(() => m.default),
      );
    }
  });
  // baluard:// deep links (extension eye icon). Validated in Rust, routed
  // to VaultView through a window event; stashed here while locked and
  // flushed the moment auth reaches unlocked, so nothing is revealed first.
  onSettled(() => {
    void initDeepLink(
      (kind, payload) =>
        window.dispatchEvent(
          new CustomEvent(kind === "entry" ? "baluard:open-entry" : "baluard:new-entry", {
            detail: payload,
          }),
        ),
      () => auth.status() === "unlocked",
    );
  });
  createEffect(
    () => auth.status(),
    (status) => {
      if (status !== "unlocked") return;
      flushPendingEntry((kind, payload) =>
        window.dispatchEvent(
          new CustomEvent(kind === "entry" ? "baluard:open-entry" : "baluard:new-entry", {
            detail: payload,
          }),
        ),
      );
    },
  );
  // Tray peer-to-peer status line: refresh on unlock and every minute.
  // Locked vaults and daemon errors both land on the same muted label.
  let pushTrayP2p = async () => {
    let label = "P2P sync: off";
    try {
      const st = JSON.parse(await daemon("sync.p2p.status"));
      if (st.running) {
        const n = Array.isArray(st.peers) ? st.peers.length : 0;
        label = n > 0 ? `P2P sync: on (${n} ${n === 1 ? "peer" : "peers"})` : "P2P sync: on";
      }
    } catch {
      label = "P2P sync: locked";
    }
    try {
      await setTrayP2p(label);
    } catch {}
  };
  createEffect(
    () => auth.status(),
    (status) => {
      if (status === "unlocked") pushTrayP2p();
    },
  );
  const trayP2pTimer = setInterval(pushTrayP2p, 60000);
  onCleanup(() => clearInterval(trayP2pTimer));

  onSettled(() => {
    (async () => {
      try {
        const isMac = navigator.userAgent.includes("Mac");
        // Detect macOS to apply titlebar adjustments
        if (isMac) {
          document.documentElement.classList.add("platform-mac");
        } else {
          // Linux and Windows have no native menu, so the tray menu was the
          // only exit path until the keyboard shortcut below. e.code keys on
          // the physical key, so it survives non-Latin keyboard layouts.
          window.addEventListener("keydown", (e) => {
            if (e.ctrlKey && e.code === "KeyQ") {
              e.preventDefault();
              invoke("exit_app").catch(() => {});
            }
          });
        }

        // Version gate FIRST: a stale daemon answers old protocol shapes and
        // every later probe would misread it as vault state.
        try {
          const v = await invoke("daemon_version");
          if (v && v.matches === false) {
            setVersionMismatch(`${v.version || "?"} / expected ${v.expected}`);
            await showWindow();
            return;
          }
        } catch {
          // Pre-handshake desktops have no command; dev/browser tests skip.
        }

        // Autofill is off app-wide by default; inputs opt in with data-autofill="on".
        disableAutofill();

        // Try to open + probe the active vault. Best-effort: if the daemon is
        // reachable and a vault is already unlocked (e.g. resumed session),
        // jump straight in. Failures here are NOT proof that no vault exists.
        let daemonUp = true;
        try {
          await daemon("vault.open");
          const info = JSON.parse(await daemon("vault.info"));
          if (info.unlocked) {
            auth.setStatus("unlocked");
            auth.setVaultInfo(info);
            return;
          }
        } catch (e) {
          if (/Cannot connect/i.test(e.message)) daemonUp = false;
          // Any other error (e.g. "Vault not opened", stale active) just means
          // the user must pick/unlock a vault — handled by the login screen.
        }

        if (!daemonUp) return; // daemon down: stay on default (locked) screen

        // Decide create-vs-login by whether ANY vault is registered. An empty
        // install opens on the welcome chooser (create / open online / open
        // local) — the same decision surface a last-vault detach lands on.
        try {
          const data = JSON.parse(await daemon("vaults.list"));
          const count = Array.isArray(data.vaults) ? data.vaults.length : 0;
          if (count === 0) auth.setStatus("welcome");
        } catch {
          // Could not read the registry — stay on the login screen rather than
          // risk clobbering an existing install with the create flow.
        }
      } finally {
        // Start hidden in the tray (launch-at-login included): skip the
        // reveal; the tray icon restores the window. A failed prefs read
        // must default to showing, never to a permanently invisible app.
        let startHidden = false;
        let runInBackgroundPref = true;
        let trayHintShownPref = false;
        try {
          const prefs = await getDesktopPrefs();
          startHidden = prefs.start_hidden === true;
          runInBackgroundPref = prefs.run_in_background !== false;
          trayHintShownPref = prefs.tray_hint_shown === true;

          // One-time migration/hydration between localStorage and desktop-prefs.json
          // so both Tauri 1.x and the future Rune client read one store.
          const migratePatch = {};
          const lsTheme = localStorage.getItem("baluard-theme");
          if (prefs.theme && prefs.theme !== "system") {
            localStorage.setItem("baluard-theme", prefs.theme);
          } else if (lsTheme && lsTheme !== "system") {
            migratePatch.theme = lsTheme;
          }

          const lsLocale = localStorage.getItem("baluard-locale");
          if (prefs.locale && prefs.locale !== "en") {
            localStorage.setItem("baluard-locale", prefs.locale);
          } else if (lsLocale && lsLocale !== "en") {
            migratePatch.locale = lsLocale;
          }

          const lsUpdateAuto = localStorage.getItem("baluard.updateChecks");
          if (prefs.updater_auto_checks === false) {
            localStorage.setItem("baluard.updateChecks", "off");
          } else if (lsUpdateAuto === "off") {
            migratePatch.updater_auto_checks = false;
          }

          const lsLastCheck = Number(localStorage.getItem("baluard.updateLastCheck"));
          if (prefs.updater_last_check_at) {
            localStorage.setItem("baluard.updateLastCheck", String(prefs.updater_last_check_at));
          } else if (Number.isFinite(lsLastCheck) && lsLastCheck > 0) {
            migratePatch.updater_last_check_at = lsLastCheck;
          }

          const lsTrayHint = localStorage.getItem("baluard.trayHint.v1") === "1";
          if (prefs.tray_hint_shown) {
            localStorage.setItem("baluard.trayHint.v1", "1");
          } else if (lsTrayHint) {
            migratePatch.tray_hint_shown = true;
            trayHintShownPref = true;
          }

          const lsCloneWarned = localStorage.getItem("baluard.clone2faDismissed");
          if (prefs.clone_warned && Object.keys(prefs.clone_warned).length > 0) {
            localStorage.setItem("baluard.clone2faDismissed", JSON.stringify(prefs.clone_warned));
          } else if (lsCloneWarned) {
            try {
              const parsed = JSON.parse(lsCloneWarned);
              if (parsed && typeof parsed === "object" && Object.keys(parsed).length > 0) {
                migratePatch.clone_warned = parsed;
              }
            } catch {}
          }

          const lsCategoriesCollapsed = localStorage.getItem("baluard-categories-collapsed") === "true";
          if (prefs.categories_collapsed) {
            localStorage.setItem("baluard-categories-collapsed", "true");
          } else if (lsCategoriesCollapsed) {
            migratePatch.categories_collapsed = true;
          }

          if (Object.keys(migratePatch).length > 0) {
            updateDesktopPrefs(migratePatch).catch(() => {});
          }
        } catch {}
        // Fail visible: a hidden window with no tray icon strands the user
        // (GNOME without an SNI host renders no tray at all), so there the
        // pref yields. Same invariant as the close-path stranding guard.
        if (startHidden) {
          try {
            if (await invoke("tray_host_offline")) startHidden = false;
          } catch {}
        }
        if (!startHidden) {
          await showWindow();
        }
        // One-time hint, non-Mac only: closing the window hides to the tray
        // rather than quitting, which reads as a dead app on Linux/Windows
        // otherwise (macOS users expect the dock + Cmd+Q convention). Only
        // meaningful when run-in-background is on — off, closing quits.
        try {
          const isMac = navigator.userAgent.includes("Mac");
          if (
            !isMac &&
            runInBackgroundPref &&
            !trayHintShownPref &&
            !localStorage.getItem("baluard.trayHint.v1")
          ) {
            localStorage.setItem("baluard.trayHint.v1", "1");
            updateDesktopPrefs({ tray_hint_shown: true }).catch(() => {});
            toastInfo(t("app.trayHint"));
          }
        } catch {
          // Storage or prefs unavailable (tests, private mode): skip the hint.
        }

        // Linux only, GNOME only, emitted once per session by the ksni tray
        // when no StatusNotifier host is reachable: without a shell extension
        // GNOME renders no tray icons at all, so the user needs the pointer.
        // Tauri does not buffer events, so the spawn-time emit can land
        // before this listener exists — query the current state too.
        let unListenHostOffline;
        try {
          unListenHostOffline = await listen("tray://host-offline", () => {
            toastInfo(t("app.trayHostMissing"));
          });
          if (await invoke("tray_host_offline")) {
            toastInfo(t("app.trayHostMissing"));
          }
        } catch {
          // Non-Tauri contexts (tests): skip.
        }
        onCleanup(() => unListenHostOffline && unListenHostOffline());
      }
    })();
  });

  return (
    <UpdateProvider>
      <VaultSwitcherProvider>
      <div class="app relative w-full h-full overflow-hidden">
        {/* D79: updates ride above everything; a stale daemon blocks all */}
        <Show when={versionMismatch()}>
          <VersionGate detail={versionMismatch()} />
        </Show>
        <UpdateBanner />
        {/* macOS window drag region */}
        <Show when={navigator.userAgent.includes("Mac")}>
          <div data-tauri-drag-region class="absolute top-0 left-0 right-0 h-7 z-50 cursor-default" />
        </Show>
        {/* Toast overlay — always rendered */}
        <ToastContainer />
        {/* Auth screens — covered by vault when unlocked */}
        <Show when={auth.status() !== "unlocked"}>
          <div class="app__auth absolute inset-0">
            <Show when={auth.status() === "welcome"} fallback={
              <Show when={auth.status() === "setup"} fallback={
                <Show when={auth.status() === "recovery"} fallback={
                  <Show when={auth.status() === "recover"} fallback={
                    <Show when={auth.status() === "init" || auth.status() === "creating"}
                      fallback={<LoginScreen />}>
                      <CreateVaultScreen />
                    </Show>
                  }>
                    <RecoverVaultScreen />
                  </Show>
                }>
                  <RecoveryScreen />
                </Show>
              }>
                <SetupScreen />
              </Show>
            }>
              <WelcomeScreen />
            </Show>
          </div>
        </Show>

        {/* Vault — mounts instantly, animates its own entrance */}
        <Show when={auth.status() === "unlocked"}>
          <div class="app__vault absolute inset-0 vault-enter">
            <VaultProvider>
              <AgentApprovalProvider>
              <ConflictResolutionProvider>
                <AutoSyncProvider>
                  <AutoSyncIndicator />
                  <StorageCleanupGate />
                  <VaultView />
                  <ConflictResolutionPanel />
                  <DevTriggerSlot />
                </AutoSyncProvider>
              </ConflictResolutionProvider>
              </AgentApprovalProvider>
            </VaultProvider>
          </div>
        </Show>
      </div>
      </VaultSwitcherProvider>
    </UpdateProvider>
  );
}
