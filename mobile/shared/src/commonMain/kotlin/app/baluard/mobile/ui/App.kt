package app.baluard.mobile.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.FastOutLinearInEasing
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.EnterTransition
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.scaleOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import app.baluard.mobile.auth.AuthViewModel
import app.baluard.mobile.auth.UnlockScreen
import app.baluard.mobile.platform.AppBackground
import app.baluard.mobile.data.AttachmentLineStatus
import app.baluard.mobile.data.VaultRepository
import app.baluard.mobile.data.vaultTimeoutToken
import app.baluard.mobile.data.vaultTimeoutMinutes
import app.baluard.mobile.detail.CipherDetailScreen
import app.baluard.mobile.detail.CipherDetailViewModel
import app.baluard.mobile.detail.NotesScreen
import app.baluard.mobile.edit.EditCipherScreen
import app.baluard.mobile.edit.EditCipherViewModel
import app.baluard.mobile.onboarding.CreateVaultScreen
import app.baluard.mobile.onboarding.DeviceCodeScreen
import app.baluard.mobile.onboarding.EnrollDeviceScreen
import app.baluard.mobile.onboarding.OnboardingScreen
import app.baluard.mobile.onboarding.ProviderConnectScreen
import app.baluard.mobile.MobileVault
import app.baluard.mobile.i18n.t
import app.baluard.mobile.monetization.Entitlements
import app.baluard.mobile.onboarding.ProviderFlowViewModel
import app.baluard.mobile.onboarding.RepoPickerScreen
import app.baluard.mobile.onboarding.slugFromGitUrl
import app.baluard.mobile.platform.AppPaths
import app.baluard.mobile.platform.VaultRegistry
import app.baluard.mobile.platform.isMeteredNetwork
import app.baluard.mobile.platform.observeMeteredNetwork
import app.baluard.mobile.ui.components.ConflictResolutionPanel
import app.baluard.mobile.ui.theme.BaluardTheme
import app.baluard.mobile.ui.components.BaluardOutlinedButton
import app.baluard.mobile.ui.components.BaluardPrimaryButton
import app.baluard.mobile.ui.toast.Toast
import app.baluard.mobile.ui.toast.ToastHost
import app.baluard.mobile.vault.CategoryListScreen
import app.baluard.mobile.vault.EntryListKind
import app.baluard.mobile.vault.ForeignHits
import app.baluard.mobile.vault.EntryListScreen
import app.baluard.mobile.vault.TagListScreen
import app.baluard.mobile.vault.VaultHomeScreen
import app.baluard.mobile.vault.VaultListViewModel
import app.baluard.mobile.settings.GitBackupScreen
import app.baluard.mobile.settings.P2pSettingsScreen
import app.baluard.mobile.settings.PeopleScreen
import app.baluard.mobile.settings.ActivityScreen
import app.baluard.mobile.settings.CollectionsScreen
import app.baluard.mobile.settings.ContactsScreen
import app.baluard.mobile.settings.GroupsScreen
import app.baluard.mobile.settings.OutboxesScreen
import app.baluard.mobile.settings.SpaceScreen
import app.baluard.mobile.settings.SettingsCategory
import app.baluard.mobile.settings.SettingsScreen
import app.baluard.mobile.settings.SettingsViewModel
import app.baluard.mobile.settings.VaultDiagnosticsScreen
import app.baluard.mobile.generator.GeneratorScreen
import app.baluard.mobile.generator.GeneratorViewModel
import app.baluard.mobile.totp.TotpViewModel
import app.baluard.mobile.sync.ConflictViewModel
import app.baluard.mobile.sync.SyncCoordinator
import app.baluard.mobile.sync.PendingPushAction
import app.baluard.mobile.sync.SyncPhase
import app.baluard.mobile.sync.flashPushResult
import app.baluard.mobile.sync.pendingPushAction
import app.baluard.mobile.sync.runSyncCycle
import app.baluard.mobile.sync.syncOutcomeToast
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlin.time.TimeSource
import kotlin.time.Duration.Companion.seconds
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Unlocked-subtree navigation (flat back stack, no nav library yet). */
internal sealed interface Nav {
    data object List : Nav
    data class Detail(val cipherId: String) : Nav
    data class Notes(val cipherId: String) : Nav
    data class Edit(val cipherId: String?) : Nav
    data object Generator : Nav
    data object Settings : Nav
    data object People : Nav
    data object Collections : Nav
    data object Groups : Nav
    data object Space : Nav
    data object Activity : Nav
    data object Contacts : Nav
    data object Outboxes : Nav
    data object GitBackup : Nav
    data object P2pSettings : Nav
    data object Diagnostics : Nav
    data class EntryList(val kind: EntryListKind) : Nav
    data object CategoryList : Nav
    data object TagList : Nav
}

private fun navDepth(nav: Nav): Int = when (nav) {
    is Nav.List -> 0
    is Nav.Detail, Nav.Generator, Nav.Settings, is Nav.EntryList, Nav.CategoryList, Nav.TagList -> 1
    // Settings sub-pages sit one level below Settings: back animates a pop.
    Nav.People, Nav.Collections, Nav.Groups, Nav.Space, Nav.Activity, Nav.Contacts, Nav.Outboxes, Nav.GitBackup, Nav.P2pSettings, Nav.Diagnostics -> 2
    is Nav.Edit, is Nav.Notes -> 2
}

/**
 * Where a back gesture from [nav] lands; null at the list root (the system
 * shows back-to-home there, so there is nothing in-app to preview). Mirrors
 * the commit handler in [BaluardApp]; kept pure so the predictive preview
 * and the commit can never disagree.
 */
internal fun predictiveBackDestination(nav: Nav, origin: Nav?): Nav? = when (nav) {
    Nav.List -> null
    is Nav.Notes -> Nav.Detail(nav.cipherId)
    is Nav.Detail, is Nav.Edit -> origin ?: Nav.List
    Nav.People, Nav.Collections, Nav.Groups, Nav.Space, Nav.Activity, Nav.Contacts, Nav.Outboxes, Nav.GitBackup, Nav.P2pSettings, Nav.Diagnostics -> Nav.Settings
    else -> Nav.List
}

internal fun providerStageDepth(stage: ProviderFlowViewModel.Stage): Int = when (stage) {
    ProviderFlowViewModel.Stage.PickProvider -> 0
    is ProviderFlowViewModel.Stage.DeviceCode,
    ProviderFlowViewModel.Stage.WebAuth,
    is ProviderFlowViewModel.Stage.Repos,
    -> 1
    ProviderFlowViewModel.Stage.Cloning -> 2
    ProviderFlowViewModel.Stage.Enroll -> 3
}

/**
 * Where a back gesture inside the open-from-provider flow lands; null at
 * [ProviderFlowViewModel.Stage.PickProvider] (the outer root host handles
 * backing out to onboarding/unlock) or while an operation is busy.
 */
internal fun providerStageBackDestination(
    stage: ProviderFlowViewModel.Stage,
    busy: Boolean,
    repos: List<app.baluard.mobile.MobileRepo>,
): ProviderFlowViewModel.Stage? = if (busy) {
    null
} else {
    when (stage) {
        is ProviderFlowViewModel.Stage.DeviceCode,
        ProviderFlowViewModel.Stage.WebAuth,
        is ProviderFlowViewModel.Stage.Repos,
        -> ProviderFlowViewModel.Stage.PickProvider
        ProviderFlowViewModel.Stage.Enroll -> if (repos.isEmpty()) {
            ProviderFlowViewModel.Stage.PickProvider
        } else {
            ProviderFlowViewModel.Stage.Repos(repos)
        }
        else -> null
    }
}

/** Top-level navigation stages. */
private sealed interface RootStage {
    data object Onboarding : RootStage
    data object CreateVault : RootStage
    data object OpenProvider : RootStage
    data object Unlock : RootStage
    data object Unlocked : RootStage
}

/**
 * Root navigation (plan §5): no vault at the default path -> OnboardingScreen;
 * vault exists -> UnlockScreen; unlocked -> VaultListScreen. The create flow
 * replaces the onboarding root until its recovery-phrase ack completes, then
 * lands directly in the vault list (the FFI returns the vault unlocked). The
 * open-from-provider flow (connect -> code -> repos -> clone -> enroll) is
 * driven by [ProviderFlowViewModel] stages.
 *
 * [vaultPath] overrides the platform default (host intent / debug builds).
 */
@Composable
fun App(
    vaultPath: String? = null,
    // Autofill save handoff (Phase 6 P4): a login the OS captured lands on a
    // prefilled create editor, after unlock if the vault was locked.
    savePrefill: app.baluard.mobile.platform.AutofillSavePrefill? = null,
    onSavePrefillConsumed: () -> Unit = {},
    // Autofill picker "View / edit" handoff: land on the tapped entry's
    // detail, immediately if unlocked, right after unlock otherwise.
    openCipherId: String? = null,
    onOpenCipherConsumed: () -> Unit = {},
    // Passkey provider fulfillment (G10 §9): the staged framework request
    // (validated at the trampoline gate) rendered as a full-screen overlay.
    passkeyRequest: app.baluard.mobile.passkeys.PasskeyUiRequest? = null,
    onPasskeyResult: (String) -> Unit = {},
    onPasskeyCancel: () -> Unit = {},
    onPasskeyUnlockComplete: () -> Unit = {},
    // Client-only facts (app version, Android version, background
    // restriction state) prepended to the diagnostics report on copy,
    // evaluated when the user copies so the flags are fresh. Empty on
    // platforms that do not supply it.
    clientEnv: () -> String = { "" },
) {
    BaluardTheme {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
            var path by remember(vaultPath) {
            mutableStateOf(
                vaultPath?.takeIf { it.isNotBlank() }
                    // BL0128: a plain intent extra is attacker-settable, so
                    // it keys the app only when it names a vault the
                    // registry discovered (marker-checked); else ignored.
                    ?.takeIf { candidate ->
                        app.baluard.mobile.platform.VaultRegistry.listVaults()
                            .any { it.path == candidate }
                    }
                    ?: app.baluard.mobile.platform.VaultRegistry.loadActiveVault()
                        ?.takeIf { AppPaths.vaultExists(it) }
                    ?: AppPaths.defaultVaultPath()
            )
        }
        var hasVault by remember { mutableStateOf(AppPaths.vaultExists(path)) }
        // Sync feedback phases per screen and the screen a Detail was opened
        // from (back goes there).
        var homeSyncPhase by remember { mutableStateOf(SyncPhase.Idle) }
        var listSyncPhase by remember { mutableStateOf(SyncPhase.Idle) }
        // True while a debounced push sits in the runtime's queue; shown as
        // a muted upload icon on the sync buttons and cleared from polled
        // runtime status, never from a UI timer. Each new mutation bumps
        // [pushArmEpoch], restarting the watcher with a fresh budget; the
        // baseline is the last_sync stamp at arm time, because a FAILED
        // cycle returns to Idle without advancing it.
        var pushPending by remember { mutableStateOf(false) }
        var pushInFlight by remember { mutableStateOf(false) }
        var pushArmEpoch by remember { mutableStateOf(0) }
        var pendingBaselineSync by remember { mutableStateOf<ULong?>(null) }
        val supporterBannerPrefs = remember { app.baluard.mobile.platform.SupporterBannerPrefs() }
        var firstManualSyncDone by remember { mutableStateOf(supporterBannerPrefs.hasCompletedFirstManualSync()) }
        var lastBannerDismissedMs by remember { mutableStateOf(supporterBannerPrefs.lastDismissedEpochMs()) }
        var detailOrigin by remember { mutableStateOf<Nav?>(null) }
        // Clone-in-progress target: chosen at repo pick, consumed at enroll.
        var pendingVaultPath by remember { mutableStateOf<String?>(null) }

        var showCreate by remember { mutableStateOf(false) }
        var showOpen by remember { mutableStateOf(false) }
        // ADR 0102: the hub/list Sync buttons gate like the Settings one.
        var showSyncUpgrade by remember { mutableStateOf(false) }
        // Attachments-line rewrite blocking (non-dismissable): another
        // device compacted the line and this device has not run the
        // guided resolution. Reads and autofill keep working; the
        // runtime refuses writes until the pull lands. The full-screen
        // alert collapses to a persistent bar when the user chooses to
        // keep reading; there is no dismiss without acting.
        var pendingCleanup by remember { mutableStateOf<AttachmentLineStatus?>(null) }
        var cleanupCollapsed by remember { mutableStateOf(false) }
        var cleanupBusy by remember { mutableStateOf(false) }
        // Vault identity the gate was armed for; declared early because
        // the vault switch below must clear it (Kotlin locals precede use).
        var cleanupVaultId by remember { mutableStateOf<String?>(null) }
        val entitlement by Entitlements.state.collectAsState()
        var unlocked by remember { mutableStateOf(false) }
        // Where the create ceremony writes. Set by the switcher's create row
        // (fresh directory) or first-run staging (the default vault path); the
        // mount and both completion arms consume it, and it is nulled on
        // completion AND cancel so stale state can never route a later
        // first-run creation into the wrong directory.
        var createTarget by remember { mutableStateOf<String?>(null) }

        val repo = remember { VaultRepository() }
        val configStore = remember { app.baluard.mobile.platform.SyncConfigStore() }
        val initialConfig = remember { configStore.load() }
        var networkMetered by remember { mutableStateOf(isMeteredNetwork()) }
        val sync = remember { SyncCoordinator(initialConfig) }
        val settingsVm = remember { SettingsViewModel(initialConfig) }
        val auth = remember { AuthViewModel(repo, initialConfig, networkMetered) }
        val conflictVm = remember { ConflictViewModel() }
        val listVm = remember { VaultListViewModel(repo) }
        // The hub search belongs to one vault; a query typed there must not
        // filter the next vault's hub after a switch.
        LaunchedEffect(path) { listVm.setQuery("") }
        // G24 §4.9: merged app-search fan-out source. The AuthViewModel owns
        // the session map; the ViewModel stays free of auth wiring.
        listVm.foreignSearch = { query, excludePath ->
            val out = ArrayList<ForeignHits>()
            for ((p, name, v) in auth.mergeSearchSessions(excludePath)) {
                val metas = runCatching { repo.listCiphers(v) }.getOrDefault(emptyList())
                out.add(ForeignHits(p, name, metas))
            }
            out
        }
        val flowVm = remember { ProviderFlowViewModel(repo, auth) }
        val detailVm = remember { CipherDetailViewModel(repo) }
        val editVm = remember { EditCipherViewModel(repo) }
        val totpVm = remember { TotpViewModel(repo) }
        val generatorVm = remember { GeneratorViewModel(repo) }
        var autoLockToken by remember { mutableStateOf(VaultRepository.DEFAULT_VAULT_TIMEOUT) }
        var nav by remember { mutableStateOf<Nav>(Nav.List) }
        var settingsCategory by remember { mutableStateOf<SettingsCategory?>(null) }
        // A locked vault must not keep decrypted entries or the search
        // haystack in memory — one observer covers every lock path.
        LaunchedEffect(unlocked) {
            if (!unlocked) {
                listVm.clear()
                detailVm.clear()
                editVm.clear()
                settingsCategory = null
            }
        }
        // Cached auto-lock policy so onResume can lock synchronously, before
        // a single frame of unlocked content draws.
        var timeoutMins by remember { mutableStateOf<Long?>(null) }
        LaunchedEffect(path, unlocked, nav, autoLockToken) {
            timeoutMins = null
            if (unlocked) {
                val v = auth.vault() ?: return@LaunchedEffect
                timeoutMins = vaultTimeoutMinutes(vaultTimeoutToken(v))
            }
        }
        var saveRevision by remember { mutableStateOf(0) }
        val scope = rememberCoroutineScope()
        DisposableEffect(Unit) {
            val sub = observeMeteredNetwork { metered ->
                scope.launch { networkMetered = metered }
            }
            onDispose { sub.close() }
        }
        // Land on the prefilled create editor when a save handoff arrives
        // (immediately if unlocked, right after unlock otherwise).
        LaunchedEffect(savePrefill) {
            if (savePrefill != null) {
                detailOrigin = null
                nav = Nav.Edit(null)
            }
        }
        LaunchedEffect(openCipherId) {
            if (openCipherId != null) {
                detailOrigin = null
                nav = Nav.Detail(openCipherId)
                onOpenCipherConsumed()
            }
        }
        // Passkey provider unlock leg (plan §4): the sheet waits for a
        // re-list; fire once when the in-app unlock completes. The callback
        // closes MainActivity with the fresh Begin response.
        LaunchedEffect(passkeyRequest, unlocked) {
            if (passkeyRequest is app.baluard.mobile.passkeys.PasskeyUiRequest.Unlock && unlocked) {
                onPasskeyUnlockComplete()
            }
        }
        // Multi-Space switch (S4-9): a cached, still-unlocked target adopts
        // with no unlock ceremony (desktop VaultHost parity); anything else
        // locks the outgoing vault and drops to the unlock screen as before.
        val switchVault: (String) -> Unit = { target ->
            scope.launch {
                if (auth.switchTo(target)) {
                    app.baluard.mobile.platform.VaultRegistry.saveActiveVault(target)
                    path = target
                    hasVault = true
                    detailOrigin = null
                    unlocked = true
                    nav = Nav.List
                    homeSyncPhase = SyncPhase.Idle
                    listSyncPhase = SyncPhase.Idle
                    pushPending = false
                    pushInFlight = false
                    pendingBaselineSync = null
                    // A cleanup gate armed for the outgoing vault must
                    // never act on the new one; the keyed effect below
                    // re-evaluates against the fresh vault.
                    pendingCleanup = null
                    cleanupCollapsed = false
                    cleanupVaultId = null
                    auth.vault()?.let { v ->
                        runCatching { sync.onUnlock(v) }
                        conflictVm.refresh(v)
                    }
                } else {
                    runCatching { auth.lock() }
                    conflictVm.clear()
                    app.baluard.mobile.platform.VaultRegistry.saveActiveVault(target)
                    path = target
                    hasVault = AppPaths.vaultExists(target)
                    detailOrigin = null
                    unlocked = false
                    nav = Nav.List
                    homeSyncPhase = SyncPhase.Idle
                    listSyncPhase = SyncPhase.Idle
                    pushPending = false
                    pushInFlight = false
                    pendingBaselineSync = null
                }
            }
        }


        // Shared sync runner: guarantees a visible spin, then reports the
        // outcome phase. Used by the hub and the filtered entry lists.
        val startSync: (MobileVault, (SyncPhase) -> Unit) -> Unit = { vault, setPhase ->
            scope.launch {
                runSyncCycle(
                    doPull = { sync.syncNow(vault) },
                    afterPull = {
                        runCatching {
                            conflictVm.refresh(vault)
                            listVm.refresh(vault)
                        }
                        saveRevision++
                    },
                    setPhase = setPhase,
                    onResult = { ok, tag, detail ->
                        if (ok) {
                            pushPending = false
                            pushInFlight = false
                            if (!firstManualSyncDone) {
                                supporterBannerPrefs.markFirstManualSyncCompleted()
                                firstManualSyncDone = true
                            }
                        }
                        syncOutcomeToast(tag, detail, ::t)
                    },
                )
            }
        }

        val vaultDisplayName = remember(path, saveRevision) {
            runCatching { app.baluard.mobile.platform.VaultRegistry.listVaults() }
                .getOrNull()
                ?.firstOrNull { it.path == path }?.name
                ?: path.substringAfterLast('/')
        }

        var createBackAllowed by remember { mutableStateOf(true) }

        // Check for a pending line rewrite whenever the vault unlocks:
        // attach_status works on a locked vault, but the gate only
        // matters once the user can act. The check keys on the vault
        // id so a switch re-evaluates and stale gate state never acts on
        // the wrong vault (cleared on lock and on switch above).
        LaunchedEffect(unlocked, cleanupVaultId) {
            if (!unlocked) {
                pendingCleanup = null
                cleanupCollapsed = false
                cleanupVaultId = null
                return@LaunchedEffect
            }
            val v = auth.vault() ?: return@LaunchedEffect
            cleanupVaultId = v.vaultId()
            val st = runCatching { repo.attachStatus(v) }.getOrNull() ?: return@LaunchedEffect
            if (st.rewritten && !st.foreign) {
                pendingCleanup = st
                cleanupCollapsed = false
            } else {
                pendingCleanup = null
            }
        }
        var cleanupError by remember { mutableStateOf<String?>(null) }
        val resolveCleanup: () -> Unit = {
            val gateId = cleanupVaultId
            if (!cleanupBusy && gateId != null) scope.launch {
                cleanupBusy = true
                cleanupError = null
                try {
                    val v = auth.vault()
                    // A vault switch between arm and click must not act
                    // on the new vault (the gate described the old one).
                    if (v != null && v.vaultId() == gateId) {
                        val report = repo.attachResolve(v)
                        pendingCleanup = null
                        cleanupCollapsed = false
                        cleanupVaultId = null
                        Toast.success(
                            if (report.discarded > 0) {
                                t("settings.cleanupDone", report.discarded)
                            } else {
                                t("settings.cleanupDoneNone")
                            }
                        )
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // Surface the real daemon reason inline: the toast
                    // hides behind the dialog window, so the copy the
                    // user can read is the error line, not the toast.
                    val msg = e.message.orEmpty()
                    cleanupError = msg.ifEmpty { t("settings.cleanupFailed") }
                    Toast.error(msg.ifEmpty { t("settings.cleanupFailed") })
                } finally {
                    cleanupBusy = false
                }
            }
        }

        // Auto-lock on background/return, per the vault's timeout policy.
        // Reads the policy fresh each time so Settings changes apply live.
        AppBackground.onPause = {
            if (unlocked) scope.launch {
                val vault = auth.vault() ?: return@launch
                val token = runCatching { vaultTimeoutToken(vault) }.getOrNull() ?: return@launch
                if (token == "immediately") {
                    auth.lock()
                    nav = Nav.List
                    unlocked = false
                }
            }
        }
        AppBackground.onResume = { backgroundedMs ->
            val mins = timeoutMins
            if (mins != null && unlocked && backgroundedMs >= mins * 60_000L) {
                // Flip first: the lock IPC is async and unlocked content
                // must not draw for even one frame after the deadline.
                nav = Nav.List
                unlocked = false
                scope.launch { auth.lock() }
            }
        }

        // Persist + apply every settings change (toggles live beyond the
        // Settings screen now; previously each visit reset them).
        val configState = settingsVm.config.collectAsState()
        val bgScheduler = remember { app.baluard.mobile.platform.BackgroundSyncScheduler() }
        LaunchedEffect(configState.value) {
            val cfg = configState.value
            sync.updateConfig(cfg)
            configStore.save(cfg)
            bgScheduler.setEnabled(
                cfg.backgroundSyncEnabled,
                cfg.backgroundIntervalMinutes,
            )
        }
        LaunchedEffect(configState.value, networkMetered) {
            val cfg = configState.value
            auth.applyNudgePolicy(cfg.syncAfterChange, cfg.wifiOnly, networkMetered)
        }

        /** B6: runtime idle-timeout reached — zeroize keys, drop to unlock. */
        suspend fun doAutoLock() {
            val bioEnrolled = runCatching {
                val path = app.baluard.mobile.platform.VaultRegistry.loadActiveVault()
                    ?: app.baluard.mobile.platform.AppPaths.defaultVaultPath()
                app.baluard.mobile.platform.Biometric().isEnrolled(path)
            }.getOrDefault(false)
            runCatching { auth.lock() }
            runCatching { app.baluard.mobile.platform.CredentialStoreSync.onVaultLocked(bioEnrolled) }
            conflictVm.clear()
            nav = Nav.List
            unlocked = false
        }

        // B3 sync wiring: pull right after unlock. Foreground/background glue
        // rides the Activity lifecycle (single-activity app): ON_START ->
        // guarded pull, ON_STOP -> flush the 5s debounce before suspension.
        // The 10-min focus guard lives in the runtime, so flicker collapses
        // there; the suspend bridge parks on the shared tokio runtime.
        LifecycleEventEffect(Lifecycle.Event.ON_START) {
            scope.launch {
                // Paired browsers stay reachable across process
                // restarts: rebuild serving from prefs if needed.
                runCatching { app.baluard.mobile.tether.TetherStore.resumeIfNeeded() }
                runCatching { app.baluard.mobile.platform.CredentialStoreSync.onAppForeground() }
                // ADR 0102: the entitlement decides sync, so refresh at every
                // foreground and apply the result to the unlock-tail switch
                // before any other sync event can fire.
                runCatching { Entitlements.refresh() }.getOrNull()?.let { ent ->
                    auth.applyAutosyncPolicy(ent.syncUnlocked)
                    // P2P rides the same gate (review R7): a lapsed trial
                    // or lost entitlement must stop the endpoint, not keep
                    // syncing behind the locked settings card.
                    if (!ent.p2pUnlocked) {
                        auth.vault()?.let { v -> runCatching { repo.p2pDisable(v) } }
                    }
                }
            }
            auth.vault()?.let { v ->
                scope.launch {
                    // B6: lock check FIRST — returning to the foreground after
                    // a long background stretch must not flash the vault UI.
                    if (v.shouldAutoLock()) return@launch doAutoLock()
                    runCatching { sync.onForeground(v) }
                    conflictVm.refresh(v)
                    runCatching { app.baluard.mobile.platform.CredentialStoreSync.refresh(v) }
                }
            }
        }
        LifecycleEventEffect(Lifecycle.Event.ON_STOP) {
            auth.vault()?.let { v -> scope.launch { runCatching { sync.onBackground(v) } } }
            // Multi-Space rule (S4-9): only the vault on screen may ride out a
            // background stretch (its own vault timeout governs it); cached
            // vaults have no timer while inactive, so they lock on background —
            // the desktop lock-all-on-blur twin.
            scope.launch { runCatching { auth.lockInactiveSessions() } }
        }

        LaunchedEffect(unlocked) {
            app.baluard.mobile.tether.TetherStore.setActiveVault(if (unlocked) auth.vault() else null)
            if (unlocked) {
                auth.vault()?.let { v ->
                    runCatching { sync.onUnlock(v) }
                    conflictVm.refresh(v)
                    runCatching { app.baluard.mobile.platform.CredentialStoreSync.refresh(v) }
                }
            }
        }

        // B4/B6: poll while unlocked + foregrounded. Conflict check surfaces
        // NeedsDecision pauses from background pulls; auto-lock check drives
        // the runtime's idle policy (foreground-lifecycle, no background
        // walker — plan §3.5). Both are cheap local FFI reads.
        suspend fun checkAutoLock() {
            // Enforce EVERY session's timeout (the desktop walker's
            // replacement), then the active vault's own check — an expired
            // cached vault must not survive its configured timeout unlocked.
            auth.enforceAutoLock()
            val v = auth.vault() ?: return
            if (v.shouldAutoLock()) doAutoLock()
        }

        LaunchedEffect(unlocked) {
            while (unlocked && isActive) {
                checkAutoLock()
                if (unlocked) auth.vault()?.let { v ->
                    conflictVm.refresh(v)
                    // 30s offline retry probe (plan §3.5): the runtime no-ops
                    // unless the vault is Offline; the coordinator spaces calls.
                    runCatching { sync.offlineTick(v) }
                }
                delay(15_000)
            }
        }

        /** Fire-and-forget the 5s debounced push after any local mutation. */
        fun notifyMutation() {
            auth.vault()?.let { v ->
                scope.launch {
                    val armed = runCatching { sync.onMutation(v) }.getOrDefault(false)
                    val st = runCatching { sync.status(v) }.getOrNull()
                    // Only an active remote is a truthful "waiting" state, and
                    // a conflict-paused vault queues the edit without arming a
                    // push, so neither may light the icon. Never write false
                    // here: a second mutation must not clear the first one's
                    // still-armed push.
                    if (st != null && st.active &&
                        !st.state.equals("needsdecision", true)
                    ) {
                        if (armed) {
                            pendingBaselineSync = st.lastSync
                            pushPending = true
                            pushInFlight = true
                            pushArmEpoch++
                        } else {
                            pushPending = true
                            pushInFlight = false
                            Toast.show("info", t("sync.savedLocallyTapToSync"), manual = true)
                        }
                    }
                    conflictVm.refresh(v)
                    runCatching { app.baluard.mobile.platform.CredentialStoreSync.refresh(v) }
                }
            }
        }

        // Watch the runtime while a debounced push is queued. The cycle is
        // invisible to runSyncCycle (which only drives manual syncs), so the
        // end of the wait and its outcome are read from polled status. The
        // wall-clock cap only backs a wedged runtime (SYNC_OP_TIMEOUT is 60s);
        // every new mutation restarts the watcher with a fresh budget.
        LaunchedEffect(pushInFlight, pushArmEpoch) {
            if (!pushInFlight) return@LaunchedEffect
            val startMark = TimeSource.Monotonic.markNow()
            var sawQueued = false
            var sawFlight = false
            while (startMark.elapsedNow() < 75.seconds) {
                val v = auth.vault() ?: break
                val st = try {
                    sync.status(v)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    null
                } ?: break
                if (st.pending > 0u || st.state.equals("dirty", true)) sawQueued = true
                if (st.state.equals("syncing", true)) sawFlight = true
                val advanced = st.lastSync != null && st.lastSync != pendingBaselineSync
                when (pendingPushAction(st.state, sawQueued, sawFlight, advanced)) {
                    PendingPushAction.Keep -> Unit
                    PendingPushAction.Success -> {
                        pushPending = false
                        pushInFlight = false
                        scope.launch { flashPushResult(true, { homeSyncPhase = it }, { homeSyncPhase }) }
                        scope.launch { flashPushResult(true, { listSyncPhase = it }, { listSyncPhase }) }
                    }
                    PendingPushAction.Failure -> {
                        pushPending = false
                        pushInFlight = false
                        scope.launch { flashPushResult(false, { homeSyncPhase = it }, { homeSyncPhase }) }
                        scope.launch { flashPushResult(false, { listSyncPhase = it }, { listSyncPhase }) }
                    }
                    PendingPushAction.Clear -> {
                        pushPending = false
                        pushInFlight = false
                    }
                }
                if (!pushInFlight) break
                delay(1_000)
            }
            pushPending = false
            pushInFlight = false
        }

        val currentRoot = when {
            unlocked -> RootStage.Unlocked
            showCreate -> RootStage.CreateVault
            showOpen -> RootStage.OpenProvider
            !hasVault -> RootStage.Onboarding
            else -> RootStage.Unlock
        }

        val cancelFlowToPreviousRoot: (isCreate: Boolean) -> Unit = { isCreate ->
            val target = path
            if (isCreate) createTarget = null
            scope.launch {
                if (auth.switchTo(target)) {
                    unlocked = true
                } else {
                    runCatching { auth.lock() }
                    conflictVm.clear()
                    hasVault = AppPaths.vaultExists(target)
                    unlocked = false
                }
                if (isCreate) showCreate = false else showOpen = false
            }
        }

        Box(Modifier.fillMaxSize()) {
            PredictiveNavHost(
                targetState = currentRoot,
                depth = { stage ->
                    when (stage) {
                        RootStage.Onboarding, RootStage.Unlock -> 0
                        RootStage.CreateVault, RootStage.OpenProvider -> 1
                        RootStage.Unlocked -> 2
                    }
                },
                backDestination = { stage ->
                    val fallbackRoot = if (hasVault) RootStage.Unlock else RootStage.Onboarding
                    when (stage) {
                        RootStage.CreateVault -> if (createBackAllowed) fallbackRoot else null
                        RootStage.OpenProvider -> {
                            if (flowVm.stage is ProviderFlowViewModel.Stage.PickProvider && !flowVm.busy) {
                                fallbackRoot
                            } else {
                                null
                            }
                        }
                        else -> null
                    }
                },
                onBack = {
                    when (currentRoot) {
                        RootStage.CreateVault -> if (createBackAllowed) cancelFlowToPreviousRoot(true)
                        RootStage.OpenProvider -> cancelFlowToPreviousRoot(false)
                        else -> Unit
                    }
                },
                customTransition = {
                    if (targetState is RootStage.Unlocked) {
                        (fadeIn(animationSpec = tween(280, easing = FastOutSlowInEasing)) +
                            scaleIn(initialScale = 0.97f, animationSpec = tween(280, easing = FastOutSlowInEasing)))
                            .togetherWith(fadeOut(animationSpec = tween(180, easing = FastOutLinearInEasing)))
                    } else if (initialState is RootStage.Unlocked) {
                        fadeIn(animationSpec = tween(200, easing = FastOutSlowInEasing))
                            .togetherWith(
                                fadeOut(animationSpec = tween(180, easing = FastOutLinearInEasing)) +
                                    scaleOut(targetScale = 0.97f, animationSpec = tween(180, easing = FastOutLinearInEasing)),
                            )
                    } else {
                        null
                    }
                },
                label = "RootStageTransition",
                modifier = Modifier.fillMaxSize(),
            ) { rootStage ->
                when (rootStage) {
                    RootStage.Unlocked -> auth.vault()?.let { vault ->
                        val navScreen: @Composable (Nav) -> Unit = { n ->
                            when (n) {
                                Nav.List -> VaultHomeScreen(
                                    vault = vault,
                                    listViewModel = listVm,
                                    syncPhase = homeSyncPhase,
                                    pending = pushPending,
                                    onSyncClick = { startSync(vault) { homeSyncPhase = it } },
                                    showSupporterBanner = app.baluard.mobile.monetization.shouldShowSupporterBanner(
                                        isSupporter = entitlement.syncUnlocked,
                                        firstManualSyncDone = firstManualSyncDone,
                                        lastDismissedEpochMs = lastBannerDismissedMs,
                                        nowEpochMs = app.baluard.mobile.platform.Clock.currentTimeMillis(),
                                    ),
                                    onSupportClick = { showSyncUpgrade = true },
                                    onDismissSupporterBanner = {
                                        val now = app.baluard.mobile.platform.Clock.currentTimeMillis()
                                        supporterBannerPrefs.markDismissed(now)
                                        lastBannerDismissedMs = now
                                    },
                                    onAddEntry = { nav = Nav.Edit(null) },
                                    onOpenGenerator = { nav = Nav.Generator },
                                    onOpenSettings = {
                                        settingsCategory = null
                                        nav = Nav.Settings
                                    },
                                    onLock = {
                                        scope.launch {
                                            auth.lock()
                                            unlocked = false
                                        }
                                    },
                                    onOpenKind = { nav = Nav.EntryList(it) },
                                    onOpenCategories = { nav = Nav.CategoryList },
                                    onOpenTags = { nav = Nav.TagList },
                                    onCipherClick = {
                                        detailOrigin = null
                                        nav = Nav.Detail(it)
                                    },
                                    onForeignOpen = { targetPath, cipherId ->
                                        // Fast path: the vault's session is
                                        // still unlocked - adopt it and open
                                        // the entry. Anything else falls back
                                        // to the normal switch (unlock screen).
                                        scope.launch {
                                            if (auth.switchTo(targetPath)) {
                                                app.baluard.mobile.platform.VaultRegistry.saveActiveVault(targetPath)
                                                path = targetPath
                                                auth.vault()?.let { v ->
                                                    runCatching { sync.onUnlock(v) }
                                                    conflictVm.refresh(v)
                                                }
                                                detailOrigin = null
                                                nav = Nav.Detail(cipherId)
                                            } else {
                                                switchVault(targetPath)
                                            }
                                        }
                                    },
                                    vaultName = vaultDisplayName,
                                    vaultPath = path,
                                    onSwitchVault = switchVault,
                                    onDetachVault = { targetPath ->
                                        // Drop the vault's cached session
                                        // and biometric KEK before the
                                        // directory moves aside.
                                        scope.launch {
                                            auth.forgetSession(targetPath)
                                            app.baluard.mobile.platform.Biometric().disenroll(targetPath)
                                            VaultRegistry.detach(targetPath)
                                        }
                                    },
                                    onAddVault = {
                                        // Stage flip only — the current vault
                                        // stays unlocked so cancel returns to
                                        // it without re-auth.
                                        unlocked = false
                                        showOpen = true
                                        nav = Nav.List
                                    },
                                    onCreateVault = {
                                        // Same stage flip; the current vault
                                        // stays unlocked in the session.
                                        unlocked = false
                                        createTarget = AppPaths.nextCreatedVaultPath()
                                        showCreate = true
                                        nav = Nav.List
                                    },
                                    revision = saveRevision,
                                )

                                is Nav.EntryList -> EntryListScreen(
                                    kind = n.kind,
                                    vault = vault,
                                    listViewModel = listVm,
                                    syncPhase = listSyncPhase,
                                    pending = pushPending,
                                    onSyncClick = { startSync(vault) { listSyncPhase = it } },
                                    onSyncNudge = { notifyMutation() },
                                    onCipherClick = {
                                        detailOrigin = nav
                                        nav = Nav.Detail(it)
                                    },
                                    onBack = { nav = Nav.List },
                                    revision = saveRevision,
                                )

                                Nav.CategoryList -> CategoryListScreen(
                                    listViewModel = listVm,
                                    onCategory = { nav = Nav.EntryList(EntryListKind.Type(it)) },
                                    onBack = { nav = Nav.List },
                                )

                                Nav.TagList -> TagListScreen(
                                    listViewModel = listVm,
                                    onTag = { nav = Nav.EntryList(EntryListKind.Tag(it)) },
                                    onBack = { nav = Nav.List },
                                )

                                is Nav.Detail -> CipherDetailScreen(
                                    vault = vault,
                                    cipherId = n.cipherId,
                                    detailViewModel = detailVm,
                                    totpViewModel = totpVm,
                                    onEdit = { nav = Nav.Edit(n.cipherId) },
                                    onOpenNotes = { nav = Nav.Notes(n.cipherId) },
                                    onBack = {
                                        nav = detailOrigin ?: Nav.List
                                        detailOrigin = null
                                    },
                                    revision = saveRevision,
                                )

                                is Nav.Notes -> NotesScreen(
                                    vault = vault,
                                    cipherId = n.cipherId,
                                    viewModel = detailVm,
                                    onBack = { nav = Nav.Detail(n.cipherId) },
                                )

                                is Nav.Edit -> EditCipherScreen(
                                    vault = vault,
                                    cipherId = n.cipherId,
                                    viewModel = editVm,
                                    initialPrefill = savePrefill.takeIf { n.cipherId == null },
                                    onPrefillConsumed = onSavePrefillConsumed,
                                    onSaved = {
                                        saveRevision++
                                        notifyMutation()
                                        nav = if (n.cipherId == null) Nav.List else Nav.Detail(n.cipherId)
                                        Toast.success(t("toast.saved"))
                                    },
                                    onDeleted = { permanent ->
                                        saveRevision++
                                        notifyMutation()
                                        n.cipherId?.takeIf { permanent }?.let(listVm::evictContent)
                                        nav = Nav.List
                                        Toast.success(t(if (permanent) "toast.deleted" else "toast.trashed"))
                                    },
                                    onCancelled = { nav = if (n.cipherId == null) Nav.List else Nav.Detail(n.cipherId) },
                                )

                                Nav.Generator -> GeneratorScreen(
                                    viewModel = generatorVm,
                                    vault = vault,
                                    onBack = { nav = Nav.List },
                                )

                                Nav.Settings -> SettingsScreen(
                                    vault = vault,
                                    coordinator = sync,
                                    viewModel = settingsVm,
                                    vaultTimeoutToken = autoLockToken,
                                    // Removal and sealing act on the vault the
                                    // SESSION belongs to, never on a plain
                                    // intent-supplied path (BL0128).
                                    vaultPath = auth.sessionVaultPath() ?: path,
                                    authViewModel = auth,
                                    onIconsChanged = { saveRevision++ },
                                    onVaultRemoved = {
                                        scope.launch { auth.forget() }
                                        Toast.success(t("toast.vaultRemoved"))
                                        // Prefer another discovered vault over
                                        // onboarding when one exists on disk.
                                        val others = runCatching {
                                            VaultRegistry.listVaults()
                                        }.getOrDefault(emptyList())
                                        val next = others.firstOrNull { it.path != path }
                                        if (next != null) {
                                            VaultRegistry.saveActiveVault(next.path)
                                            path = next.path
                                            hasVault = true
                                            Toast.success(t("toast.vaultSwitched", next.name))
                                        } else {
                                            VaultRegistry.saveActiveVault("")
                                            hasVault = false
                                        }
                                        unlocked = false
                                        nav = Nav.List
                                    },
                                    repo = repo,
                                    onOpenPeople = { nav = Nav.People },
                                    onOpenCollections = { nav = Nav.Collections },
                                    onOpenGroups = { nav = Nav.Groups },
                                    onOpenSpace = { nav = Nav.Space },
                                    onSyncNudge = { notifyMutation() },
                                    onOpenActivity = { nav = Nav.Activity },
                                    onOpenContacts = { nav = Nav.Contacts },
                                    onOpenOutboxes = { nav = Nav.Outboxes },
                                    onOpenDiagnostics = { nav = Nav.Diagnostics },
                                    onOpenGitBackup = { nav = Nav.GitBackup },
                                    onOpenP2pSettings = { nav = Nav.P2pSettings },
                                    selectedCategory = settingsCategory,
                                    onSelectCategory = { settingsCategory = it },
                                    onVaultTimeoutChange = { token ->
                                        autoLockToken = token
                                        scope.launch {
                                            auth.vault()?.let { v ->
                                                runCatching { repo.setVaultTimeout(v, token) }
                                            }
                                        }
                                    },
                                    onBack = { nav = Nav.List },
                                )

                                Nav.People -> PeopleScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.Collections -> CollectionsScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.Groups -> GroupsScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.Space -> SpaceScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                    onFamilyCreated = { newPath, newVault ->
                                        scope.launch {
                                            path = newPath
                                            app.baluard.mobile.platform.VaultRegistry.saveActiveVault(newPath)
                                            hasVault = true
                                            auth.adopt(newPath, newVault)
                                            unlocked = true
                                            nav = Nav.List
                                            runCatching { sync.onUnlock(newVault) }
                                            conflictVm.refresh(newVault)
                                        }
                                    },
                                )
                                Nav.Activity -> ActivityScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                )
                                Nav.Contacts -> ContactsScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.Outboxes -> OutboxesScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.GitBackup -> GitBackupScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.P2pSettings -> P2pSettingsScreen(
                                    vault = vault,
                                    repo = repo,
                                    onBack = { nav = Nav.Settings },
                                    onSyncNudge = { notifyMutation() },
                                )
                                Nav.Diagnostics -> VaultDiagnosticsScreen(
                                    vault = vault,
                                    vaultPath = path,
                                    repo = repo,
                                    clientEnv = clientEnv,
                                    onBack = { nav = Nav.Settings },
                                )
                            }
                        }
                        PredictiveNavHost(
                            targetState = nav,
                            depth = ::navDepth,
                            backDestination = { predictiveBackDestination(it, detailOrigin) },
                            resetKey = unlocked to cleanupVaultId,
                            onBack = {
                                when {
                                    nav is Nav.Notes -> {
                                        nav = Nav.Detail(checkNotNull(nav as? Nav.Notes).cipherId)
                                    }
                                    nav is Nav.Detail || nav is Nav.Edit -> {
                                        nav = detailOrigin ?: Nav.List
                                        detailOrigin = null
                                    }
                                    nav is Nav.People || nav is Nav.Collections || nav is Nav.Groups ||
                                        nav is Nav.Space || nav is Nav.Activity || nav is Nav.Contacts ||
                                        nav is Nav.Outboxes || nav is Nav.GitBackup || nav is Nav.P2pSettings || nav is Nav.Diagnostics -> {
                                        nav = Nav.Settings
                                    }
                                    nav != Nav.List -> nav = Nav.List
                                }
                            },
                            label = "NavTransition",
                        ) { n ->
                            navScreen(n)
                        }
                    }

                    RootStage.CreateVault -> CreateVaultScreen(
                        vaultPath = createTarget ?: path,
                        authViewModel = auth,
                        onCreated = {
                            val target = createTarget ?: return@CreateVaultScreen
                            path = target
                            app.baluard.mobile.platform.VaultRegistry.saveActiveVault(target)
                            hasVault = true
                            showCreate = false
                            createTarget = null
                            unlocked = true
                            nav = Nav.List
                            // Session adoption already happened in
                            // CreateVaultViewModel (auth.adopt); run the same
                            // post-unlock tail a vault switch gets.
                            auth.vault()?.let { v ->
                                scope.launch {
                                    runCatching { sync.onUnlock(v) }
                                    conflictVm.refresh(v)
                                }
                            }
                        },
                        onCancelled = { cancelFlowToPreviousRoot(true) },
                        onCanCancelChange = { createBackAllowed = it },
                    )

                    RootStage.OpenProvider -> {
                        PredictiveNavHost(
                            targetState = flowVm.stage,
                            depth = ::providerStageDepth,
                            backDestination = { providerStageBackDestination(it, flowVm.busy, flowVm.repos) },
                            enabled = flowVm.canGoBack(),
                            onBack = { flowVm.back() },
                            label = "ProviderStageTransition",
                        ) { stage ->
                            val code = stage as? ProviderFlowViewModel.Stage.DeviceCode
                            val repos = stage as? ProviderFlowViewModel.Stage.Repos
                            when {
                                code != null -> DeviceCodeScreen(
                                    vm = flowVm,
                                    flow = code.flow,
                                    onAuthorized = { },
                                    onCancelled = { flowVm.backToPickProvider() },
                                )

                                stage is ProviderFlowViewModel.Stage.Enroll -> EnrollDeviceScreen(
                                    vm = flowVm,
                                    authViewModel = auth,
                                    vaultPath = pendingVaultPath ?: path,
                                    onEnrolled = {
                                        // Switch to the freshly enrolled vault.
                                        pendingVaultPath?.let { target ->
                                            path = target
                                            VaultRegistry.saveActiveVault(target)
                                        }
                                        hasVault = AppPaths.vaultExists(path)
                                        showOpen = false
                                        unlocked = true
                                        pendingVaultPath = null
                                    },
                                    onCancelled = { flowVm.backToRepos() },
                                )

                                repos != null || stage is ProviderFlowViewModel.Stage.Cloning -> RepoPickerScreen(
                                    vm = flowVm,
                                    repos = (repos?.repos ?: flowVm.repos),
                                    targetPathFor = { repo ->
                                        // Fresh directory per vault; remembered
                                        // so enrollment lands in the same one.
                                        AppPaths.nextVaultPath(
                                            repo.fullName.substringBefore('/'),
                                            repo.name,
                                        ).also { pendingVaultPath = it }
                                    },
                                    onCloneDone = { },
                                    onCancelled = { flowVm.backToPickProvider() },
                                )

                                else -> ProviderConnectScreen(
                                    vm = flowVm,
                                    onDeviceCodeStarted = { },
                                    onPatConnected = { },
                                    targetPathForCustom = { url ->
                                        AppPaths.nextVaultPath(
                                            "custom",
                                            slugFromGitUrl(url),
                                        ).also { pendingVaultPath = it }
                                    },
                                    onCancelled = {
                                        // Same fast-path restore as the create
                                        // cancel: the current vault is still
                                        // unlocked in the session.
                                        val target = path
                                        scope.launch {
                                            if (auth.switchTo(target)) {
                                                unlocked = true
                                            } else {
                                                runCatching { auth.lock() }
                                                conflictVm.clear()
                                                hasVault = AppPaths.vaultExists(target)
                                                unlocked = false
                                            }
                                            showOpen = false
                                        }
                                    },
                                )
                            }
                        }
                    }

                    RootStage.Onboarding -> OnboardingScreen(
                        onCreateVault = {
                            // First run: the ceremony targets the default
                            // vault path; both entries flow through one var.
                            createTarget = path
                            showCreate = true
                        },
                        onOpenProvider = { showOpen = true },
                        onRecovered = { recovered ->
                            // G6: kit recovery on a fresh device — adopt
                            // the vault as active; the unlock stage takes
                            // it from here with the new password.
                            app.baluard.mobile.platform.VaultRegistry.saveActiveVault(recovered)
                            path = recovered
                            hasVault = true
                        },
                    )

                    RootStage.Unlock -> UnlockScreen(
                        vaultPath = path,
                        authViewModel = auth,
                        onUnlocked = { unlocked = true },
                    )
                }
            }

        // B4 overlay: a paused conflict blocks the sync cycle; the decision
        // is unavoidable by design (no dismiss control on the panel).
        conflictVm.current?.let { dto ->
            ConflictResolutionPanel(
                conflict = dto,
                queued = conflictVm.queued,
                resolving = conflictVm.resolving,
                error = conflictVm.error,
                onVerdict = { verdict ->
                    scope.launch {
                        auth.vault()?.let { v ->
                            // Refresh the list on success: keep_both adds a
                            // cloned entry; the other verdicts may drop one.
                            if (conflictVm.resolve(v, verdict)) saveRevision++
                        }
                    }
                },
                onRetry = {
                    scope.launch { auth.vault()?.let { conflictVm.refresh(it) } }
                },
            )
        }
            // Passkey fulfillment overlay: renders over the hub (or over the
            // unlock screen once a locked vault is unlocked — auth.vault()
            // gates it, so a locked mid-flow lock re-routes to unlock).
            passkeyRequest?.let { pk ->
                when (pk) {
                    is app.baluard.mobile.passkeys.PasskeyUiRequest.Create ->
                        auth.vault()?.let { vault ->
                            Surface(
                                modifier = Modifier.fillMaxSize().statusBarsPadding(),
                                color = MaterialTheme.colorScheme.background,
                            ) {
                                app.baluard.mobile.ui.passkey.PasskeyCreateScreen(
                                    vault = vault,
                                    request = pk,
                                    onResult = onPasskeyResult,
                                    onCancel = onPasskeyCancel,
                                )
                            }
                        }

                    is app.baluard.mobile.passkeys.PasskeyUiRequest.Assert ->
                        auth.vault()?.let { vault ->
                            Surface(
                                modifier = Modifier.fillMaxSize().statusBarsPadding(),
                                color = MaterialTheme.colorScheme.background,
                            ) {
                                app.baluard.mobile.ui.passkey.PasskeyAssertScreen(
                                    vault = vault,
                                    request = pk,
                                    onResult = onPasskeyResult,
                                    onCancel = onPasskeyCancel,
                                )
                            }
                        }

                    is app.baluard.mobile.passkeys.PasskeyUiRequest.Unlock -> Unit
                }
            }
            // Attachments-line rewrite gate: full-screen and
            // non-dismissable (only Get updates or Keep reading); the
            // collapsed bar stays until the resolution lands.
            val cleanup = pendingCleanup
            if (cleanup != null) {
                if (!cleanupCollapsed) {
                    Dialog(
                        onDismissRequest = { /* non-dismissable by design */ },
                        properties = DialogProperties(
                            dismissOnBackPress = false,
                            dismissOnClickOutside = false,
                            usePlatformDefaultWidth = false,
                        ),
                    ) {
                        Surface(
                            modifier = Modifier.fillMaxSize(),
                            color = MaterialTheme.colorScheme.background,
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .verticalScroll(rememberScrollState())
                                    .padding(24.dp),
                                verticalArrangement = Arrangement.Center,
                            ) {
                                Text(
                                    t("settings.cleanupTitle"),
                                    style = MaterialTheme.typography.titleLarge,
                                )
                                Spacer(Modifier.height(12.dp))
                                Text(
                                    t("settings.cleanupBody"),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                cleanup.compactionDevice?.let { device ->
                                    Spacer(Modifier.height(8.dp))
                                    val kb = (cleanup.compactionBytes ?: 0L) / 1024.0
                                    val size = if (kb >= 1024) {
                                        "${(kb / 1024 * 10).toInt() / 10.0} MB"
                                    } else {
                                        "${(kb * 10).toInt() / 10.0} KB"
                                    }
                                    Text(
                                        t(
                                            "settings.attachCleanedDetails",
                                            device.take(8),
                                            cleanup.compactionReclaimed ?: 0L,
                                            size,
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                Spacer(Modifier.height(16.dp))
                                var showAdvanced by remember { mutableStateOf(false) }
                                TextButton(onClick = { showAdvanced = !showAdvanced }) {
                                    Text(t("settings.cleanupAdvanced"))
                                }
                                if (showAdvanced) {
                                    Text(
                                        t("settings.cleanupAdvancedBody"),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                                cleanupError?.let { err ->
                                    Spacer(Modifier.height(12.dp))
                                    Text(
                                        err,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.error,
                                    )
                                }
                                Spacer(Modifier.height(24.dp))
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    BaluardOutlinedButton(
                                        text = t("settings.cleanupKeepReading"),
                                        onClick = { cleanupCollapsed = true },
                                        modifier = Modifier.weight(1f),
                                        enabled = !cleanupBusy,
                                    )
                                    BaluardPrimaryButton(
                                        text = if (cleanupBusy) t("settings.cleanupBusy") else t("settings.cleanupAction"),
                                        onClick = resolveCleanup,
                                        modifier = Modifier.weight(1f),
                                        enabled = !cleanupBusy,
                                        loading = cleanupBusy,
                                    )
                                }
                            }
                        }
                    }
                } else {
                    // Collapsed: persistent bar. No dismiss — acting is
                    // the only way out.
                    // Bottom placement: a top bar would cover the
                    // header's back/menu controls while non-dismissable.
                    Surface(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .navigationBarsPadding()
                            .fillMaxWidth(),
                        color = MaterialTheme.colorScheme.surfaceVariant,
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                t("settings.cleanupBar"),
                                style = MaterialTheme.typography.bodySmall,
                                modifier = Modifier.weight(1f),
                            )
                            BaluardPrimaryButton(
                                text = if (cleanupBusy) t("settings.cleanupBusy") else t("settings.cleanupAction"),
                                onClick = resolveCleanup,
                                enabled = !cleanupBusy,
                                loading = cleanupBusy,
                            )
                        }
                    }
                }
            }
            // Global toasts (desktop toastSignal parity): stacked bottom-center.
            ToastHost(
                Modifier
                    .align(Alignment.TopCenter)
                    .statusBarsPadding(),
            )
            app.baluard.mobile.ui.components.UpgradeSheet(
                shown = showSyncUpgrade,
                onDismiss = { showSyncUpgrade = false },
            )
            app.baluard.mobile.tether.TetherConsentDialog()
        } // Box
        } // Surface
    } // BaluardTheme
} // App

